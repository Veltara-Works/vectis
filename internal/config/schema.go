package config

import (
	"regexp"
	"strings"
)

// ---------------------------------------------------------------------------
// VectisConfig — maps to config.yaml ("what the system is")
// ---------------------------------------------------------------------------

// VectisConfig is the top-level configuration loaded from config.yaml.
type VectisConfig struct {
	Hostname      string              `yaml:"hostname"`
	TLS           TLSConfig           `yaml:"tls"`
	Resources     ResourceConfig      `yaml:"resources"`
	ClamAV        ClamAVConfig        `yaml:"clamav"`
	Rspamd        RspamdConfig        `yaml:"rspamd"`
	Postfix       PostfixConfig       `yaml:"postfix"`
	Dovecot       DovecotConfig       `yaml:"dovecot"`
	Backup        BackupConfig        `yaml:"backup"`
	Logging       LoggingConfig       `yaml:"logging"`
	Admin         AdminConfig         `yaml:"admin"`
	Orchestrator  OrchestratorConfig  `yaml:"orchestrator"`
	Alerts        AlertsConfig        `yaml:"alerts"`
	Audit         AuditConfig         `yaml:"audit"`
	Retention     RetentionConfig     `yaml:"retention"`
	Updates       UpdatesConfig       `yaml:"updates"`
	Webmail       WebmailConfig       `yaml:"webmail"`
	Observability ObservabilityConfig `yaml:"observability"`
	RateLimits    RateLimitConfig     `yaml:"rate_limits"`
	Tracking      TrackingConfig      `yaml:"tracking"`
	Cluster       ClusterConfig       `yaml:"cluster"`
}

// TLSConfig controls certificate provisioning.
// Provider is "letsencrypt" or "custom".  When "custom", CertPath and KeyPath
// must point to PEM files on disk; the cert-extractor hands them to the services.
type TLSConfig struct {
	Provider string `yaml:"provider"`            // "letsencrypt" | "custom"
	Email    string `yaml:"email"`               // ACME account email (letsencrypt)
	CertPath string `yaml:"cert_path,omitempty"` // PEM certificate  (custom)
	KeyPath  string `yaml:"key_path,omitempty"`  // PEM private key  (custom)
}

// ResourceConfig selects a resource-limit profile that governs container
// memory and CPU constraints.
type ResourceConfig struct {
	Profile string `yaml:"profile"` // "dev" | "small" | "production" | "enterprise"
}

// ClamAVConfig controls the ClamAV antivirus sidecar.
// Setting Profile to "none" omits the container entirely.
type ClamAVConfig struct {
	Profile string `yaml:"profile"` // "none" | "dev" | "small" | "production" | "enterprise"
}

// RspamdConfig tunes the Rspamd spam-filtering thresholds.
type RspamdConfig struct {
	SpamThreshold   float64 `yaml:"spam_threshold"`   // default 6.0 (rspamd upstream default; was 15.0, at which real spam is never tagged)
	RejectThreshold float64 `yaml:"reject_threshold"` // default 20.0 — reject clear spam/phishing at SMTP; raise to 999 to only tag, never reject
	GreylistEnabled bool    `yaml:"greylist_enabled"`
	// FileSpamToJunk auto-files spam-tagged mail (rspamd's X-Spam: Yes, set at
	// the add_header/spam threshold) into the Junk folder via a global
	// sieve_before script, instead of leaving it in INBOX. Default ON — a nil
	// pointer (key absent, e.g. on installs predating this field) means enabled.
	// Set false to opt out and keep spam in INBOX.
	FileSpamToJunk *bool `yaml:"file_spam_to_junk"`
	// EnforceDMARC makes rspamd act on the sender domain's published DMARC
	// policy instead of only scoring it: p=reject failures are rejected at SMTP
	// and p=quarantine failures are tagged as spam (-> Junk). Without it, mail
	// forging a p=reject domain (including the operator's own) merely gains
	// DMARC_POLICY_REJECT points and lands in Junk. Authenticated submission and
	// local networks are never checked (rspamd's dmarc module skips them).
	// Default ON: a nil pointer (key absent) means enabled. Set false to only
	// score DMARC failures.
	EnforceDMARC *bool `yaml:"enforce_dmarc"`
	// LocalResolver runs a recursion-only unbound inside the rspamd container
	// and points rspamd's DNS at it (ADR-026, #258). Blocklists (URIBL,
	// Spamhaus, DNSWL) refuse queries that arrive via shared or public
	// resolvers, which is what the host resolver usually is on a VPS, so
	// without it those checks silently never score. Default ON: a nil pointer
	// (key absent) means enabled. Set false if the host already runs its own
	// recursive resolver and rspamd should use it.
	LocalResolver *bool `yaml:"local_resolver"`
}

// LocalResolverEnabled reports whether rspamd should resolve through the
// bundled local resolver. Absent (nil) means enabled.
func (r RspamdConfig) LocalResolverEnabled() bool {
	return r.LocalResolver == nil || *r.LocalResolver
}

// DMARCEnforced reports whether rspamd should enforce senders' DMARC
// policies. Absent (nil) means enabled.
func (r RspamdConfig) DMARCEnforced() bool {
	return r.EnforceDMARC == nil || *r.EnforceDMARC
}

// SpamToJunkEnabled reports whether spam should be auto-filed into Junk.
// Absent (nil) means enabled — the default-on behaviour, so existing installs
// that have no file_spam_to_junk key get the feature on upgrade.
func (r RspamdConfig) SpamToJunkEnabled() bool {
	return r.FileSpamToJunk == nil || *r.FileSpamToJunk
}

// PostfixConfig holds Postfix MTA knobs.
type PostfixConfig struct {
	MessageSizeLimit int    `yaml:"message_size_limit"` // bytes; default 52428800 (50 MB)
	SmtpBanner       string `yaml:"smtp_banner"`
	// StripSubmissionClientHeaders sanitises the trace headers that
	// authenticated submission (587/465) would otherwise carry to every
	// recipient. Postfix records the submitting client in a Received header —
	// its HELO name, rDNS name, public IP and (because
	// smtpd_tls_received_header is on) its TLS version and cipher. That
	// discloses the tenant's own infrastructure to every recipient, their mail
	// provider, and anyone the message is forwarded to.
	//
	// When enabled, a dedicated submission-only cleanup service rewrites the
	// header to drop the client clause while KEEPING the "by <us> (Postfix)
	// with <proto>" hop, so the trace information RFC 5321 s4.4 requires is
	// still present. X-Originating-IP is removed outright. Scoped to
	// submission/smtps — inbound :25 is untouched, so inbound Received chains
	// and Postfix's hop-count loop detection are unaffected.
	//
	// Default ON — a nil pointer (key absent, e.g. on installs predating this
	// field) means enabled, so existing installs stop leaking on upgrade. The
	// client IP is still recorded in the Postfix maillog either way; this only
	// stops it being broadcast to recipients. Set false to opt out.
	StripSubmissionClientHeaders *bool `yaml:"strip_submission_client_headers"`
	// StripSubmissionExtraHeaders lists ADDITIONAL headers to remove on the
	// submission path, e.g. ["X-Mailer", "User-Agent"]. Empty by default and
	// deliberately opt-in: unlike Received/X-Originating-IP (which the network
	// stamps on the sender), these are authored by the sender's own software
	// and some senders brand with them, so removing them silently would edit
	// the customer's message. Ignored when StripSubmissionClientHeaders is
	// false. Names are limited to letters, digits, '-' and '_' so a config
	// value cannot widen or inject a rule in the generated regexp map, and
	// headers covered by the DKIM signature are rejected (cleanup runs after
	// signing). See config.ValidateStripHeaders.
	StripSubmissionExtraHeaders []string `yaml:"strip_submission_extra_headers"`
	// InboundNotifySkipSpam suppresses the inbound notification POST (and so
	// any downstream webhook, ticket or alert) for messages rspamd flagged as
	// spam — i.e. those carrying `X-Spam: Yes`, set at the add_header
	// threshold, the same flag the Junk sieve files on.
	//
	// WHY: every inbound message to a hosted domain is BCC'd to the
	// vectis_notify pipe via recipient_bcc_maps, unconditionally. A phishing
	// run against role addresses therefore becomes one notification per
	// address per message. Observed on a live install 2026-08-31: a single
	// phishing campaign hitting four role addresses produced four support
	// tickets and four operator emails. The notification is only useful for
	// mail a human would act on.
	//
	// Spam is still DELIVERED and still filed to Junk — this suppresses the
	// notification only, never the message.
	//
	// Default ON — a nil pointer (key absent, e.g. on installs predating this
	// field) means enabled, matching RspamdConfig.FileSpamToJunk. Set false to
	// notify for every inbound message including spam.
	InboundNotifySkipSpam *bool `yaml:"inbound_notify_skip_spam"`
	// SenderCheck is what happens when someone signed in on 587/465 sends as an
	// address that isn't theirs (their mailbox, or an alias delivering to it):
	// "report" records it and sends the message, "enforce" refuses it, "off"
	// does neither. Empty means "report".
	SenderCheck string `yaml:"sender_check"`
}

// SenderCheckMode returns SenderCheck normalised, with ok=false when it isn't a
// known value. A typo then means "report", never a silent "off".
func (p PostfixConfig) SenderCheckMode() (mode string, ok bool) {
	switch mode = strings.ToLower(strings.TrimSpace(p.SenderCheck)); mode {
	case "off", "report", "enforce":
		return mode, true
	default:
		return "report", mode == ""
	}
}

// InboundNotifySkipSpamEnabled reports whether the inbound notification should
// be suppressed for spam-flagged mail. Absent (nil) means enabled — the
// default-on behaviour, so existing installs get it on upgrade. Mirrors
// RspamdConfig.SpamToJunkEnabled.
func (p PostfixConfig) InboundNotifySkipSpamEnabled() bool {
	return p.InboundNotifySkipSpam == nil || *p.InboundNotifySkipSpam
}

// SubmissionHeaderStripEnabled reports whether submission trace headers should
// be sanitised. Absent (nil) means enabled — the default-on behaviour, so
// existing installs with no strip_submission_client_headers key get the fix on
// upgrade. Mirrors RspamdConfig.SpamToJunkEnabled.
func (p PostfixConfig) SubmissionHeaderStripEnabled() bool {
	return p.StripSubmissionClientHeaders == nil || *p.StripSubmissionClientHeaders
}

// DovecotConfig holds Dovecot IMAP/LDA knobs.
type DovecotConfig struct {
	MailLocation   string `yaml:"mail_location"`    // default "maildir:/var/vectis/mail/%d/%n/Maildir"
	QuotaDefaultMB int    `yaml:"quota_default_mb"` // default 1024
	ValkeyHost     string `yaml:"valkey_host"`      // populated from secrets at render time
	ValkeyPort     int    `yaml:"valkey_port"`      // populated from secrets at render time
}

// BackupConfig controls periodic backup behaviour. A backup_config DB row
// (set via the admin UI) takes precedence over these install-time defaults.
type BackupConfig struct {
	Enabled    bool   `yaml:"enabled"`
	Schedule   string `yaml:"schedule"` // cron expression, e.g. "0 3 * * *"
	Timezone   string `yaml:"timezone"` // IANA tz, e.g. "Australia/Sydney"; empty = UTC/container-local
	RetainDays int    `yaml:"retain_days"`
}

// LoggingConfig sets the logging driver and rotation policy for containers.
type LoggingConfig struct {
	Level     string `yaml:"level"`  // "debug" | "info" | "warn" | "error"
	Driver    string `yaml:"driver"` // Docker log driver, e.g. "json-file"
	MaxSizeMB int    `yaml:"max_size_mb"`
	MaxFiles  int    `yaml:"max_files"`
}

// AdminConfig governs the administrative HTTP interface.
type AdminConfig struct {
	ListenAddr      string `yaml:"listen_addr"`       // default ":8080"
	SessionTTLHours int    `yaml:"session_ttl_hours"` // default 24
}

// OrchestratorConfig controls the update orchestrator timeouts and behaviour.
type OrchestratorConfig struct {
	ImagePullTimeout   int `yaml:"image_pull_timeout"`   // seconds, default 300
	HealthCheckTimeout int `yaml:"health_check_timeout"` // seconds per service, default 120
	DBMigrationTimeout int `yaml:"db_migration_timeout"` // seconds, default 60
	ApplyTimeout       int `yaml:"apply_timeout"`        // seconds total, default 600
}

// AlertsConfig controls alerting for service failures and critical events.
type AlertsConfig struct {
	Email   AlertEmailConfig   `yaml:"email"`
	Webhook AlertWebhookConfig `yaml:"webhook"`
}

// AlertEmailConfig configures email-based alerts.
//
// SMTPHost is the "host:port" the alerter dials to submit mail. Empty
// disables email delivery even when Enabled=true — the api container
// has no local SMTP listener and the previous hard-coded `127.0.0.1:25`
// failed silently on every fresh install. The alerter speaks plain SMTP with
// no STARTTLS or AUTH. Typical values:
//   - "vectis-postfix:10587" — the bundled Postfix's internal listener, which
//     trusts the stack's networks (mynetworks) and applies the submission
//     trace sanitisation, as for the send API (#227)
//   - "vectis-postfix:25"    — the public listener, which no longer relays;
//     the alerter uses 10587 instead when it finds this older value
//   - ""                     — disabled; monitor logs a warning once
//
// Recipients may be left empty, in which case the alerter falls back
// to the installer's admin_email so a fresh install doesn't require
// duplicating the address in two files.
type AlertEmailConfig struct {
	Enabled    bool     `yaml:"enabled"`
	SMTPHost   string   `yaml:"smtp_host"`
	Recipients []string `yaml:"recipients"`
}

// AlertWebhookConfig configures webhook-based alerts.
type AlertWebhookConfig struct {
	Enabled bool   `yaml:"enabled"`
	URL     string `yaml:"url"`
}

// AuditConfig controls audit log retention and pruning.
type AuditConfig struct {
	RetentionDays *int `yaml:"retention_days,omitempty"` // entries older than this are pruned; unset = 90, 0 = no pruning
}

// Days returns how long audit entries are kept; 0 = forever.
func (a AuditConfig) Days() int {
	if a.RetentionDays == nil {
		return 90
	}
	return max(*a.RetentionDays, 0)
}

// RetentionConfig controls the data-retention sweeper, which purges PII-bearing
// records that would otherwise grow unbounded — engagement tracking events
// (IP + user-agent) and message metadata. Audit-log retention is handled
// separately by the audit pruner (see AuditConfig); this sweeper deliberately
// does not touch the audit trail. Each *_days knob is 0 = keep forever.
// Opt-in: every window defaults to 0 = keep forever, so an unconfigured install
// never deletes data. Set a positive value to enable a purge (recommended for
// tracking events: 90).
type RetentionConfig struct {
	TrackingEventDays   int `yaml:"tracking_event_days"`   // purge email_events (opens/clicks) older than this; 0 = keep (recommended: 90)
	MessageMetadataDays int `yaml:"message_metadata_days"` // purge messages metadata older than this; 0 = keep
	RunIntervalHours    int `yaml:"run_interval_hours"`    // how often the sweep runs; default 24
}

// UpdatesConfig controls the daily update check (internal/updatecheck). Once a
// day the server fetches the public, signed release manifest from
// dl.vectismail.com to see whether a newer Vectis release exists; the request
// carries no install identifier, licence key or usage data. A newer release is
// shown on the admin dashboard and emailed once to the admin address. Both
// default to on and are normally switched on the dashboard's Updates page
// (update_check_config). An explicit false here LOCKS the matching switch off,
// e.g. check: false for servers that must not contact the internet (it also
// stops the email); true is the same as leaving it unset.
type UpdatesConfig struct {
	Check *bool `yaml:"check,omitempty"` // false = lock the daily check off; unset/true = dashboard decides (default on)
	Email *bool `yaml:"email,omitempty"` // false = lock the email off; unset/true = dashboard decides (default on)
}

// The effective on/off state is computed by updatecheck.Effective.

// ObservabilityConfig controls optional Loki + Promtail log aggregation and Grafana.
type ObservabilityConfig struct {
	LokiEnabled    bool `yaml:"loki_enabled"`     // include Loki + Promtail containers; default false
	LokiRetainDays int  `yaml:"loki_retain_days"` // log retention in days; default 30
	GrafanaEnabled bool `yaml:"grafana_enabled"`  // include Grafana container; default false
}

// WebmailConfig controls the optional Roundcube webmail container.
type WebmailConfig struct {
	Enabled     bool `yaml:"enabled"`                 // include webmail container; false when omitted, config.yaml.example turns it on
	UploadMaxMB int  `yaml:"upload_max_mb,omitempty"` // max attachment size in MB; default 25
}

// RateLimitConfig controls Traefik rate limiting middleware for API endpoints.
// Rates are expressed as average requests per second with a burst allowance.
type RateLimitConfig struct {
	AuthAverage   int `yaml:"auth_average"`   // login/logout endpoints, default 10 req/s
	AuthBurst     int `yaml:"auth_burst"`     // burst above average, default 20
	APIAverage    int `yaml:"api_average"`    // general API endpoints, default 50 req/s
	APIBurst      int `yaml:"api_burst"`      // burst above average, default 100
	MutateAverage int `yaml:"mutate_average"` // mutating endpoints (POST/PATCH/DELETE), default 20 req/s
	MutateBurst   int `yaml:"mutate_burst"`   // burst above average, default 40
}

// TrackingConfig controls email open/click engagement tracking. Disabled by
// default: recording recipient IP + user-agent is personal-data processing
// (GDPR), so operators must explicitly opt in. When false, the tracking pixel
// and click-redirect still function but no engagement event is recorded.
type TrackingConfig struct {
	Enabled bool `yaml:"enabled"` // record open/click events; default false
}

// ClusterConfig controls multi-node clustering (Phase 3).
// When Enabled is false (default), the system runs in single-node mode.
type ClusterConfig struct {
	Enabled        bool            `yaml:"enabled"`                    // enable cluster mode; default false
	NodeName       string          `yaml:"node_name,omitempty"`        // unique node name; defaults to hostname
	AdvertiseAddr  string          `yaml:"advertise_addr,omitempty"`   // address other nodes use to reach this one (host:port)
	SeedNodes      []string        `yaml:"seed_nodes,omitempty"`       // initial nodes to contact for cluster join
	Services       []string        `yaml:"services,omitempty"`         // services this node runs: ["postfix","dovecot","api","rspamd"]
	HeartbeatSec   int             `yaml:"heartbeat_sec,omitempty"`    // heartbeat interval in seconds; default 10
	LeaderLeaseSec int             `yaml:"leader_lease_sec,omitempty"` // leader lease duration in seconds; default 30
	PgBouncer      PgBouncerConfig `yaml:"pgbouncer"`
}

// PgBouncerConfig controls the PgBouncer connection pooler (Phase 3.3).
type PgBouncerConfig struct {
	Enabled         bool   `yaml:"enabled"`                     // include PgBouncer container; default false
	PoolMode        string `yaml:"pool_mode,omitempty"`         // "transaction" (default) or "session"
	DefaultPoolSize int    `yaml:"default_pool_size,omitempty"` // default 20
	MaxClientConn   int    `yaml:"max_client_conn,omitempty"`   // default 200
	ListenPort      int    `yaml:"listen_port,omitempty"`       // default 6432
}

// DefaultClusterConfig returns sensible defaults for clustering.
func DefaultClusterConfig() ClusterConfig {
	return ClusterConfig{
		Enabled:        false,
		HeartbeatSec:   10,
		LeaderLeaseSec: 30,
		PgBouncer: PgBouncerConfig{
			Enabled:         false,
			PoolMode:        "transaction",
			DefaultPoolSize: 20,
			MaxClientConn:   200,
			ListenPort:      6432,
		},
	}
}

// DefaultRateLimits returns sensible defaults for rate limiting.
func DefaultRateLimits() RateLimitConfig {
	return RateLimitConfig{
		AuthAverage:   10,
		AuthBurst:     20,
		APIAverage:    50,
		APIBurst:      100,
		MutateAverage: 20,
		MutateBurst:   40,
	}
}

// ---------------------------------------------------------------------------
// VectisSecrets — maps to secrets.yaml ("what must never hit git")
// ---------------------------------------------------------------------------

// VectisSecrets is the top-level secrets structure loaded from secrets.yaml.
type VectisSecrets struct {
	Database     DatabaseSecrets     `yaml:"database"`
	Valkey       ValkeySecrets       `yaml:"valkey"`
	API          APISecrets          `yaml:"api"`
	Orchestrator OrchestratorSecrets `yaml:"orchestrator"`
	DKIM         DKIMSecrets         `yaml:"dkim"`
	OIDC         OIDCSecrets         `yaml:"oidc,omitempty"`
	SAML         SAMLSecrets         `yaml:"saml,omitempty"`
	Cloudflare   *CloudflareSecrets  `yaml:"cloudflare,omitempty"`
	ValidonX     *ValidonXSecrets    `yaml:"validonx,omitempty"`
	License      *LicenseSecrets     `yaml:"license,omitempty"`
	Rspamd       RspamdSecrets       `yaml:"rspamd,omitempty"`
}

// RspamdSecrets holds credentials used by the spam filter.
//
// SpamhausDQSKey is the operator's OWN Spamhaus Data Query Service key (#260).
// Spamhaus allows its public mirrors (rspamd's default) only for non-commercial
// use at modest volumes; anyone running Vectis for a business should register
// their own DQS key, which is free if Spamhaus accepts the registration and paid
// otherwise. Eligibility is between the operator and Spamhaus: Vectis never
// ships or proxies a key. When set, rspamd's Spamhaus ZEN and DBL lookups and
// the API's blocklist monitor query the operator's DQS zones
// (<key>.zen.dq.spamhaus.net, <key>.dbl.dq.spamhaus.net) instead.
type RspamdSecrets struct {
	SpamhausDQSKey string `yaml:"spamhaus_dqs_key,omitempty"`

	// Forward tolerates a forward-staged field on an older binary; see
	// ValidonXSecrets.Forward for the rationale.
	Forward map[string]any `yaml:",inline"`
}

// SpamhausDQSKeyFormatError is the validation error for a set but malformed DQS
// key. Shared by config.ValidateSecrets (API) and `vectis config validate` (CLI).
const SpamhausDQSKeyFormatError = "must be the key from your Spamhaus DQS account (16-63 letters and digits); it is ignored until fixed"

// SpamhausDQSKeyNotice is the operator-facing warning shown while no DQS key is
// configured (config validation, the startup log and the admin UI). Keep the
// wording in step with web/src/components/SpamhausNotice.tsx.
const SpamhausDQSKeyNotice = "no Spamhaus DQS key: spam filtering queries Spamhaus's public mirrors, " +
	"which Spamhaus allows only for non-commercial use at modest volumes. If you run this server " +
	"for a business, register your own Spamhaus DQS key (free or paid, depending on your " +
	"eligibility with Spamhaus) and set rspamd.spamhaus_dqs_key in /etc/vectis/secrets.yaml"

// dqsKeyPattern bounds what may be interpolated into rspamd's config and into
// DNS names: letters and digits only, and short enough to be one DNS label.
var dqsKeyPattern = regexp.MustCompile(`^[A-Za-z0-9]{16,63}$`)

// DQSKey returns the configured Spamhaus DQS key, lowercased, or "" when it is
// unset or malformed. A malformed key is dropped rather than rendered (it would
// land inside rspamd's config and DNS queries); ValidateSecrets reports it.
func (r RspamdSecrets) DQSKey() string {
	if !dqsKeyPattern.MatchString(r.SpamhausDQSKey) {
		return ""
	}
	return strings.ToLower(r.SpamhausDQSKey)
}

// DatabaseSecrets holds connection details and per-service credentials for
// the PostgreSQL database (three DB users per ADR-019).
//
// SuperuserPassword is the password for the built-in `postgres` superuser. It
// is only used by the Postgres container itself (POSTGRES_PASSWORD) and by the
// init-users.sh bootstrap script — application code always connects as one of
// the three least-privilege users.
type DatabaseSecrets struct {
	Host              string `yaml:"host"`
	Port              int    `yaml:"port"`
	Name              string `yaml:"name"`
	SuperuserPassword string `yaml:"superuser_password"`
	APIUser           string `yaml:"api_user"`
	APIPassword       string `yaml:"api_password"`
	PostfixUser       string `yaml:"postfix_user"`
	PostfixPassword   string `yaml:"postfix_password"`
	DovecotUser       string `yaml:"dovecot_user"`
	DovecotPassword   string `yaml:"dovecot_password"`

	// Forward tolerates a field from a future schema version pre-staged in
	// secrets.yaml on an older binary. Top-level decode is KnownFields(true),
	// which would otherwise crash on reboot. See ValidonXSecrets.Forward.
	Forward map[string]any `yaml:",inline"`
}

// ValkeySecrets holds connection details for the Valkey (Redis-compatible)
// key-value store.
type ValkeySecrets struct {
	Host     string `yaml:"host"`
	Port     int    `yaml:"port"`
	Password string `yaml:"password"`
}

// APISecrets holds the cookie-signing secret and the initial admin account
// credentials seeded by the installer.
type APISecrets struct {
	Secret              string `yaml:"secret"`                // cookie / JWT signing key
	AdminEmail          string `yaml:"admin_email"`           // initial admin, used by installer only
	AdminPassword       string `yaml:"admin_password"`        // initial admin, used by installer only
	BackupEncryptionKey string `yaml:"backup_encryption_key"` // AES-256 encryption key for backups; required for production

	// Forward tolerates a forward-staged field on an older binary; see
	// ValidonXSecrets.Forward for the rationale.
	Forward map[string]any `yaml:",inline"`
}

// OrchestratorSecrets holds authentication credentials for internal HTTP calls
// between the API server and the orchestrator.
type OrchestratorSecrets struct {
	Token       string `yaml:"token"`                   // bearer token (Phase 1 fallback)
	MTLSCertDir string `yaml:"mtls_cert_dir,omitempty"` // directory containing internal CA + certs; enables mTLS when set
}

// DKIMSecrets stores the base path where per-domain DKIM private keys live.
type DKIMSecrets struct {
	KeyBasePath string `yaml:"key_base_path"` // default "/var/vectis/dkim"

	// Forward tolerates a forward-staged field on an older binary; see
	// ValidonXSecrets.Forward for the rationale.
	Forward map[string]any `yaml:",inline"`
}

// CloudflareSecrets is retained only so pre-rc27 secrets.yaml files still
// parse — the acme.sh sidecar that consumed this token was removed in rc27
// in favour of Traefik-based cert issuance + a cert-extractor sidecar.
// The field is ignored at runtime and can be deleted from secrets.yaml.
//
// Deprecated: unused; scheduled for removal once we're comfortable asking
// operators to drop the block from secrets.yaml.
type CloudflareSecrets struct {
	APIToken string `yaml:"api_token"`
}

// OIDCSecrets holds OIDC provider configurations for admin SSO.
type OIDCSecrets struct {
	Providers map[string]OIDCProviderConfig `yaml:"providers"`
}

// OIDCProviderConfig holds the credentials and settings for a single OIDC provider.
type OIDCProviderConfig struct {
	ClientID     string   `yaml:"client_id"`
	ClientSecret string   `yaml:"client_secret"`
	DiscoveryURL string   `yaml:"discovery_url"` // e.g. https://accounts.google.com
	Scopes       []string `yaml:"scopes"`        // default: ["openid", "email", "profile"]
	Enabled      bool     `yaml:"enabled"`
}

// SAMLSecrets holds the SAML 2.0 Service Provider keypair and per-provider
// IdP configuration for Enterprise admin SSO. The SP keypair is shared across
// all providers (one SP identity per install); generate it with
// `vectis saml init-sp` or supply operator PEM.
type SAMLSecrets struct {
	SPEntityID    string `yaml:"sp_entity_id"`   // our SP entityID, e.g. https://mail.example.com/saml/metadata
	SPPrivateKey  string `yaml:"sp_private_key"` // PEM-encoded RSA private key (signs AuthnRequests / decrypts)
	SPCertificate string `yaml:"sp_certificate"` // PEM-encoded X.509 cert published in SP metadata

	Providers map[string]SAMLProviderConfig `yaml:"providers"`
}

// SAMLProviderConfig holds the settings for a single SAML IdP. Supply the IdP
// metadata either by URL (fetched at startup) or inline XML (air-gapped).
type SAMLProviderConfig struct {
	Enabled        bool   `yaml:"enabled"`
	IDPMetadataURL string `yaml:"idp_metadata_url"`     // fetched at startup; preferred
	IDPMetadataXML string `yaml:"idp_metadata_xml"`     // inline IdP metadata XML (air-gapped alternative)
	EmailAttr      string `yaml:"email_attr,omitempty"` // attribute holding email if not in NameID; default "email"
}

// ValidonXSecrets holds credentials for the ValidonX licensing service.
// When nil, the system operates in free-tier mode with all basic features enabled.
type ValidonXSecrets struct {
	BaseURL        string `yaml:"base_url"`        // e.g. https://api.validonx.com
	ServiceKey     string `yaml:"service_key"`     // service authentication key (sent as X-API-Key)
	TenantID       string `yaml:"tenant_id"`       // this server's tenant ID
	SubscriptionID string `yaml:"subscription_id"` // this server's subscription ID
	ServerID       string `yaml:"server_id"`       // unique server identifier
	// LicenseKey is the ValidonX-issued license string for this install.
	// Sent on the wire as `data.license_key` to the licensing-resolve
	// endpoint. Distinct from SubscriptionID in ValidonX's data model
	// (one subscription → many license_keys). Bootstrap install can
	// pre-seed via secrets.yaml; admin UI License page also accepts it
	// and persists to validonx_config (DB takes precedence over yaml).
	LicenseKey string `yaml:"license_key"`

	// NOTE: customer_one_key (the Vx partner key for the old keyed Customer #1
	// checkout) was removed when in-product checkout moved to Vx's KEYLESS
	// endpoint — no partner credential lives on the box any more. Existing
	// installs may still carry the line in secrets.yaml; it is tolerated by
	// the Forward catch-all below rather than crashing the loader.

	// Forward is a catch-all for fields that exist in a future version's
	// schema but not in this binary's. The yaml.v3 decoder runs in strict
	// mode (KnownFields(true)) at the top level to catch typos in real
	// operational configs — but the ValidonX section evolves across
	// releases as new endpoint contracts land, and forward-staging a
	// field in secrets.yaml before the matching binary is deployed used
	// to be a reboot-time crash (incident 2026-05-25). This inline map
	// tolerates such forward-staged fields so any future restart while
	// the operator has pre-staged a v(N+1) secret on a v(N) binary
	// keeps running on the v(N) feature set.
	//
	// Tradeoff: typos in field names INSIDE the validonx: section will
	// no longer surface at load time — they'll silently land in Forward
	// instead of erroring. Acceptable because (a) the field list is
	// small + reviewed, (b) typo'd auth secrets fail loudly at use time
	// (401 from Vx with a clear message), and (c) the alternative
	// (release-time crash on every reboot) is materially worse.
	Forward map[string]any `yaml:",inline"`
}

// ValidonXConfigured returns true if ValidonX licensing secrets are present.
func (s *VectisSecrets) ValidonXConfigured() bool {
	return s != nil && s.ValidonX != nil && s.ValidonX.BaseURL != "" && s.ValidonX.ServiceKey != ""
}

// DefaultJWKSCachePath is where a successful live JWKS fetch is persisted for
// offline reuse when no override is given. It sits in /var/vectis/license/,
// which the vectis-api service bind-mounts from the host (see the api volumes
// in docker-compose.yml.tmpl and the install mkdir list). The api container
// does NOT bind-mount /var/vectis as a whole — only specific subpaths — so a
// bare /var/vectis/jwks.json would land on the container's ephemeral layer and
// be lost on every recreate, making the resolver's cache layer dead weight.
// (The 2026-05-13 plan doc wrote /var/lib/vectis, which is wrong on both
// counts.) The host dir is created by `vectis install`.
const DefaultJWKSCachePath = "/var/vectis/license/jwks.json"

// LicenseSecrets configures the offline, Pharlux-pattern license verifier: an
// Ed25519-signed JWT minted by ValidonX (aud="vectis-mail"), verified locally
// with no per-request network call. It is ADDITIVE to the ValidonX HTTP-resolve
// path (ValidonXSecrets): when a Token is present and verifies, its verdict
// takes precedence in the feature gate (JWT-wins-when-present); when absent, the
// install behaves exactly as before (HTTP-resolve, or Free tier).
//
// The whole block is optional. NOTE: because top-level secrets.yaml decoding is
// strict (KnownFields(true)), pre-staging a `license:` block on a binary that
// predates this field crashes on reboot — deploy this binary before adding the
// block (the "don't pre-stage secrets ahead of the binary" rule). Sub-fields
// are tolerated forward via Forward below.
type LicenseSecrets struct {
	// Token is the ValidonX-issued license JWT (compact JWS). Headless/operator
	// entry path; the Phase-2 admin dashboard will also accept one. Empty leaves
	// the offline verifier inert (the gate falls through to HTTP-resolve/Free).
	Token string `yaml:"token"`
	// JWKSURL is the live JWKS endpoint (https only; http is refused). Empty
	// disables the live layer — resolution then uses the on-disk cache, then the
	// key embedded in the binary, so an air-gapped install still verifies.
	JWKSURL string `yaml:"jwks_url"`
	// JWKSCachePath is where a successful live fetch is persisted and read back
	// offline. Empty uses DefaultJWKSCachePath.
	JWKSCachePath string `yaml:"jwks_cache_path"`
	// WebhookSecret is the HMAC-SHA256 key for the license-revoke webhook
	// (POST /api/v1/admin/license/revoke). Consumed in a later phase; carried
	// here so operators can provision it in the same block.
	WebhookSecret string `yaml:"webhook_secret"`

	// Forward tolerates a forward-staged sub-field on an older binary; see
	// ValidonXSecrets.Forward for the rationale.
	Forward map[string]any `yaml:",inline"`
}

// CachePath returns the configured JWKS cache path, or DefaultJWKSCachePath
// when unset.
func (l *LicenseSecrets) CachePath() string {
	if l == nil || l.JWKSCachePath == "" {
		return DefaultJWKSCachePath
	}
	return l.JWKSCachePath
}

// OfflineConfigured reports whether an offline license token is present. The
// JWKS layers (live/cache/embedded) are always available; only a Token makes
// the verifier do anything.
func (s *VectisSecrets) OfflineConfigured() bool {
	return s != nil && s.License != nil && s.License.Token != ""
}
