package config

import (
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

// validHostnameRe matches a simple hostname or FQDN (letters, digits, hyphens,
// dots). It intentionally does not cover every edge case in RFC 952/1123 but
// rejects obviously invalid values.
var validHostnameRe = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?)*$`)

// ValidationError describes a single validation problem.
type ValidationError struct {
	Field    string
	Message  string
	Severity string // "error" or "warning"
}

// ValidationResult collects all validation problems found during a check.
type ValidationResult struct {
	Errors   []ValidationError
	Warnings []ValidationError
}

// IsValid returns true when there are no errors. Warnings alone do not make
// the result invalid.
func (r *ValidationResult) IsValid() bool {
	return len(r.Errors) == 0
}

// AddError records a validation error.
func (r *ValidationResult) AddError(field, message string) {
	r.Errors = append(r.Errors, ValidationError{
		Field:    field,
		Message:  message,
		Severity: "error",
	})
}

// AddWarning records a validation warning.
func (r *ValidationResult) AddWarning(field, message string) {
	r.Warnings = append(r.Warnings, ValidationError{
		Field:    field,
		Message:  message,
		Severity: "warning",
	})
}

// ValidateSenderCheck checks postfix.sender_check.
func ValidateSenderCheck(p PostfixConfig, r *ValidationResult) {
	if _, ok := p.SenderCheckMode(); !ok {
		r.AddError("postfix.sender_check", `must be "report", "enforce" or "off"`)
	}
}

// ValidateConfig checks a VectisConfig for structural and semantic problems. An error is
// what `vectis config apply` refuses, and so does the api: there is one set of rules.
// Whatever else deserves attention is a warning.
func ValidateConfig(cfg *VectisConfig) *ValidationResult {
	r := &ValidationResult{}

	if cfg.Hostname == "" {
		r.AddError("hostname", "must not be empty")
	} else if !validHostnameRe.MatchString(cfg.Hostname) {
		r.AddWarning("hostname", "does not look like a valid hostname")
	}

	switch cfg.TLS.Provider {
	case "letsencrypt":
		if cfg.TLS.Email == "" {
			r.AddError("tls.email", "required when tls.provider is letsencrypt")
		}
	case "custom": // the files are checked by the command line, see checkOwnCert there
	case "":
		r.AddError("tls.provider", "must not be empty (use letsencrypt or custom)")
	default:
		r.AddError("tls.provider", fmt.Sprintf("unknown provider %q (use letsencrypt or custom)", cfg.TLS.Provider))
	}

	switch cfg.Resources.Profile {
	case "dev", "small", "production", "enterprise":
	default:
		r.AddError("resources.profile", fmt.Sprintf("unknown profile %q (use dev, small, production, or enterprise)", cfg.Resources.Profile))
	}

	switch cfg.ClamAV.Profile {
	case "none", "dev", "small", "production", "enterprise":
	default:
		r.AddError("clamav.profile", fmt.Sprintf("unknown profile %q (use none, dev, small, production, or enterprise)", cfg.ClamAV.Profile))
	}

	if cfg.Rspamd.SpamThreshold <= 0 {
		r.AddError("rspamd.spam_threshold", "must be greater than 0")
	}
	if cfg.Rspamd.RejectThreshold <= 0 {
		r.AddError("rspamd.reject_threshold", "must be greater than 0")
	}

	if cfg.Postfix.MessageSizeLimit <= 0 {
		r.AddError("postfix.message_size_limit", "must be greater than 0")
	} else if cfg.Postfix.MessageSizeLimit > 104857600 {
		r.AddWarning("postfix.message_size_limit", "is more than 104857600 (100 MB): most other mail servers refuse messages of that size")
	}
	// The header names land in a Postfix regexp map.
	ValidateStripHeaders("postfix.strip_submission_extra_headers", cfg.Postfix.StripSubmissionExtraHeaders, r)
	ValidateSenderCheck(cfg.Postfix, r)

	if cfg.Dovecot.MailLocation == "" {
		r.AddError("dovecot.mail_location", "must not be empty")
	}
	if cfg.Dovecot.QuotaDefaultMB <= 0 {
		r.AddError("dovecot.quota_default_mb", "must be greater than 0")
	}

	if cfg.Backup.Enabled && cfg.Backup.Schedule == "" {
		r.AddError("backup.schedule", "required when backup is enabled")
	}
	if cfg.Backup.Enabled && cfg.Backup.RetainDays < 0 {
		r.AddError("backup.retain_days", "must not be negative (0 = keep all) when backup is enabled")
	}
	if cfg.Backup.Timezone != "" {
		if _, err := time.LoadLocation(cfg.Backup.Timezone); err != nil {
			r.AddError("backup.timezone", fmt.Sprintf("unknown IANA timezone %q (e.g. \"Australia/Sydney\", \"UTC\")", cfg.Backup.Timezone))
		}
	}

	switch cfg.Logging.Level {
	case "debug", "info", "warn", "error":
	case "":
		r.AddError("logging.level", "must not be empty (use debug, info, warn, or error)")
	default:
		r.AddError("logging.level", fmt.Sprintf("unknown level %q (use debug, info, warn, or error)", cfg.Logging.Level))
	}

	if cfg.Admin.ListenAddr == "" {
		r.AddError("admin.listen_addr", "must not be empty")
	}
	if cfg.Admin.SessionTTLHours <= 0 {
		r.AddError("admin.session_ttl_hours", "must be greater than 0")
	}

	return r
}

// ValidateSecrets checks a VectisSecrets for missing or insecure values, see ValidateConfig.
func ValidateSecrets(secrets *VectisSecrets) *ValidationResult {
	r := &ValidationResult{}
	required := func(field, value string) {
		if value == "" {
			r.AddError(field, "must not be empty")
		}
	}
	port := func(field string, value int) {
		if value <= 0 || value > 65535 {
			r.AddError(field, "must be between 1 and 65535")
		}
	}

	db := secrets.Database
	required("database.host", db.Host)
	port("database.port", db.Port)
	required("database.name", db.Name)
	required("database.api_user", db.APIUser)
	required("database.api_password", db.APIPassword)
	required("database.postfix_user", db.PostfixUser)
	required("database.postfix_password", db.PostfixPassword)
	required("database.dovecot_user", db.DovecotUser)
	required("database.dovecot_password", db.DovecotPassword)
	if db.SuperuserPassword == "" {
		// Servers from before v0.1.0 may not have it. Only a new database is set up with it.
		r.AddWarning("database.superuser_password", "is not set: only `vectis install` and `vectis backup restore --db-host` need it")
	}

	required("valkey.host", secrets.Valkey.Host)
	port("valkey.port", secrets.Valkey.Port)
	required("valkey.password", secrets.Valkey.Password)

	if s := secrets.API.Secret; s != "" && len(s) < 32 {
		r.AddError("api.secret", "must be at least 32 characters long")
	}
	required("api.secret", secrets.API.Secret)
	required("api.admin_email", secrets.API.AdminEmail)
	required("api.admin_password", secrets.API.AdminPassword)
	if p := secrets.API.AdminPassword; p != "" && utf8.RuneCountInString(p) < 8 {
		r.AddWarning("api.admin_password", "is shorter than 8 characters")
	}
	if secrets.API.BackupEncryptionKey == "" {
		r.AddWarning("api.backup_encryption_key", "is not set: backups are encrypted with api.secret instead")
	}

	required("orchestrator.token", secrets.Orchestrator.Token)
	required("dkim.key_base_path", secrets.DKIM.KeyBasePath)

	// Optional; when set it must look like a DQS key, because it is interpolated into
	// rspamd's config and into DNS names. A malformed key is dropped at render time, so
	// the operator must hear about it here (#260).
	if secrets.Rspamd.SpamhausDQSKey != "" && secrets.Rspamd.DQSKey() == "" {
		r.AddError("rspamd.spamhaus_dqs_key", SpamhausDQSKeyFormatError)
	} else if secrets.Rspamd.SpamhausDQSKey == "" {
		r.AddWarning("rspamd.spamhaus_dqs_key", SpamhausDQSKeyNotice)
	}

	return r
}

// ValidateStripHeaders checks a list of header names to strip from submitted
// mail, recording errors under field[i]. ValidateConfig uses it, and the api for
// the setting of a single domain.
//
// The names are interpolated into a generated Postfix regexp map, so only
// letters, digits, '-' and '_' are accepted: none is a regexp metacharacter or
// the '/' map delimiter, so a name can neither widen its own match ("Subject+"
// would also match Subject) nor inject or break a rule. Every real header name
// fits this set.
func ValidateStripHeaders(field string, names []string, r *ValidationResult) {
	for i, h := range names {
		f := fmt.Sprintf("%s[%d]", field, i)
		if h == "" {
			r.AddError(f, "must not be empty")
			continue
		}
		if len(h) > 78 {
			r.AddError(f, "must not exceed 78 characters")
			continue
		}
		if !validHeaderName(h) {
			r.AddError(f, "must be a header name of letters, digits, '-' and '_' only")
			continue
		}
		// Received, X-Originating-IP and Authentication-Results are always
		// handled by the built-in rules; listing them again would emit a
		// duplicate, unreachable rule.
		switch strings.ToLower(h) {
		case "received", "x-originating-ip", "authentication-results":
			r.AddError(f, "is already stripped by strip_submission_client_headers; remove it from this list")
			continue
		}
		// The submission cleanup service runs after the rspamd milter has
		// DKIM-signed the message, so removing a signed header breaks the
		// signature on every message sent from this host.
		if dkimSignedHeaders[strings.ToLower(h)] {
			r.AddError(f, "is covered by the DKIM signature; removing it would break DKIM on every outgoing message")
		}
	}
}

// dkimSignedHeaders is rspamd's default DKIM signing header list
// (default_dkim_headers in lualib/lua_ffi/dkim.lua, rspamd 4.0.1), which
// dkim_signing.conf does not override. Lower-case for case-insensitive lookup.
var dkimSignedHeaders = map[string]bool{
	"from": true, "sender": true, "reply-to": true, "subject": true,
	"date": true, "message-id": true, "to": true, "cc": true,
	"mime-version": true, "content-type": true, "content-transfer-encoding": true,
	"resent-to": true, "resent-cc": true, "resent-from": true,
	"resent-sender": true, "resent-message-id": true,
	"in-reply-to": true, "references": true,
	"list-id": true, "list-owner": true, "list-unsubscribe": true,
	"list-subscribe": true, "list-post": true,
	"openpgp": true, "autocrypt": true,
}

// validHeaderName reports whether s starts with a letter or digit and holds
// only letters, digits, '-' and '_'.
func validHeaderName(s string) bool {
	for i, c := range []byte(s) {
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case (c == '-' || c == '_') && i > 0:
		default:
			return false
		}
	}
	return true
}
