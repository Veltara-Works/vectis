package api

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/Veltara-Works/vectis/internal/config"
	"github.com/Veltara-Works/vectis/internal/engine"
)

// ---------------------------------------------------------------------------
// Response types
// ---------------------------------------------------------------------------

// redactedConfig is a copy of VectisConfig safe for API responses (no secrets).
type redactedConfig struct {
	Hostname  string                `json:"hostname"`
	TLS       redactedTLS           `json:"tls"`
	Resources config.ResourceConfig `json:"resources"`
	ClamAV    config.ClamAVConfig   `json:"clamav"`
	Rspamd    config.RspamdConfig   `json:"rspamd"`
	Postfix   config.PostfixConfig  `json:"postfix"`
	Dovecot   config.DovecotConfig  `json:"dovecot"`
	Backup    config.BackupConfig   `json:"backup"`
	Logging   config.LoggingConfig  `json:"logging"`
	Admin     config.AdminConfig    `json:"admin"`
}

type redactedTLS struct {
	Provider string `json:"provider"`
	Email    string `json:"email,omitempty"`
	CertPath string `json:"cert_path,omitempty"`
	KeyPath  string `json:"key_path,omitempty"`
}

type redactedSecrets struct {
	Database redactedDatabase `json:"database"`
	Valkey   redactedValkey   `json:"valkey"`
	API      redactedAPI      `json:"api"`
	DKIM     redactedDKIM     `json:"dkim"`
}

type redactedDatabase struct {
	Host            string `json:"host"`
	Port            int    `json:"port"`
	Name            string `json:"name"`
	APIUser         string `json:"api_user"`
	APIPassword     string `json:"api_password"`
	PostfixUser     string `json:"postfix_user"`
	PostfixPassword string `json:"postfix_password"`
	DovecotUser     string `json:"dovecot_user"`
	DovecotPassword string `json:"dovecot_password"`
}

type redactedValkey struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Password string `json:"password"`
}

type redactedAPI struct {
	Secret        string `json:"secret"`
	AdminEmail    string `json:"admin_email"`
	AdminPassword string `json:"admin_password"`
}

type redactedDKIM struct {
	KeyBasePath string `json:"key_base_path"`
}

type configResponse struct {
	Config  redactedConfig  `json:"config"`
	Secrets redactedSecrets `json:"secrets"`
}

type configValidateResponse struct {
	Valid    bool             `json:"valid"`
	Errors   []validationItem `json:"errors,omitempty"`
	Warnings []validationItem `json:"warnings,omitempty"`
}

type validationItem struct {
	Field   string `json:"field"`
	Message string `json:"message"`
}

type configDiffResponse struct {
	HasChanges bool                   `json:"has_changes"`
	Files      []engine.FileDiff      `json:"files"`
	Actions    []engine.ServiceAction `json:"actions"`
}

type configApplyResponse struct {
	FilesWritten int                    `json:"files_written"`
	Diffs        []engine.FileDiff      `json:"diffs"`
	Actions      []engine.ServiceAction `json:"actions"`
	Results      []engine.ReloadResult  `json:"results,omitempty"`
	Success      bool                   `json:"success"`
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

// handleGetConfig returns the current configuration with secrets redacted.
func (s *Server) handleGetConfig(w http.ResponseWriter, r *http.Request) {
	if s.cfg == nil || s.secrets == nil {
		respondError(w, r, http.StatusServiceUnavailable, "CONFIG_UNAVAILABLE",
			"Configuration not loaded on this server instance")
		return
	}

	cfg := s.cfg
	secrets := s.secrets

	resp := configResponse{
		Config: redactedConfig{
			Hostname:  cfg.Hostname,
			TLS:       redactedTLS{Provider: cfg.TLS.Provider, Email: cfg.TLS.Email, CertPath: cfg.TLS.CertPath, KeyPath: cfg.TLS.KeyPath},
			Resources: cfg.Resources,
			ClamAV:    cfg.ClamAV,
			Rspamd:    cfg.Rspamd,
			Postfix:   cfg.Postfix,
			Dovecot:   cfg.Dovecot,
			Backup:    cfg.Backup,
			Logging:   cfg.Logging,
			Admin:     cfg.Admin,
		},
		Secrets: redactedSecrets{
			Database: redactedDatabase{
				Host:            secrets.Database.Host,
				Port:            secrets.Database.Port,
				Name:            secrets.Database.Name,
				APIUser:         secrets.Database.APIUser,
				APIPassword:     "***",
				PostfixUser:     secrets.Database.PostfixUser,
				PostfixPassword: "***",
				DovecotUser:     secrets.Database.DovecotUser,
				DovecotPassword: "***",
			},
			Valkey: redactedValkey{
				Host:     secrets.Valkey.Host,
				Port:     secrets.Valkey.Port,
				Password: "***",
			},
			API: redactedAPI{
				Secret:        "***",
				AdminEmail:    secrets.API.AdminEmail,
				AdminPassword: "***",
			},
			DKIM: redactedDKIM{
				KeyBasePath: secrets.DKIM.KeyBasePath,
			},
		},
	}

	respond(w, r, http.StatusOK, resp)
}

// handleValidateConfig validates the current configuration without applying.
func (s *Server) handleValidateConfig(w http.ResponseWriter, r *http.Request) {
	if s.cfg == nil || s.secrets == nil {
		respondError(w, r, http.StatusServiceUnavailable, "CONFIG_UNAVAILABLE",
			"Configuration not loaded on this server instance")
		return
	}

	cfgResult := config.ValidateConfig(s.cfg)
	secretsResult := config.ValidateSecrets(s.secrets)

	var errors []validationItem
	var warnings []validationItem

	for _, e := range cfgResult.Errors {
		errors = append(errors, validationItem{Field: e.Field, Message: e.Message})
	}
	for _, e := range cfgResult.Warnings {
		warnings = append(warnings, validationItem{Field: e.Field, Message: e.Message})
	}
	for _, e := range secretsResult.Errors {
		errors = append(errors, validationItem{Field: e.Field, Message: e.Message})
	}
	for _, e := range secretsResult.Warnings {
		warnings = append(warnings, validationItem{Field: e.Field, Message: e.Message})
	}

	valid := len(errors) == 0

	status := http.StatusOK
	if !valid {
		status = http.StatusUnprocessableEntity
	}

	respond(w, r, status, configValidateResponse{
		Valid:    valid,
		Errors:   errors,
		Warnings: warnings,
	})
}

// currentSettings returns config.yaml and secrets.yaml as they are now: `vectis config
// apply` puts changes into effect without restarting the api, which must not bring the
// settings from its own start back. If they can't be used, it returns those with the error.
func (s *Server) currentSettings() (*config.VectisConfig, *config.VectisSecrets, error) {
	if s.configDir == "" {
		return s.cfg, s.secrets, nil
	}
	cfg, secrets, err := config.LoadAll(s.configDir)
	if err != nil {
		return s.cfg, s.secrets, err
	}
	for _, res := range []*config.ValidationResult{config.ValidateConfig(cfg), config.ValidateSecrets(secrets)} {
		if len(res.Errors) > 0 {
			return s.cfg, s.secrets, fmt.Errorf("%s: %s", res.Errors[0].Field, res.Errors[0].Message)
		}
	}
	return cfg, secrets, nil
}

// filterFiles renders the generated files that this container shares with the server:
// those of the spam filter. They are the only ones that follow the domains and their
// lists; all others come from config.yaml and are written by `vectis config apply`.
func (s *Server) filterFiles(ctx context.Context, cfg *config.VectisConfig, secrets *config.VectisSecrets) ([]engine.GeneratedFile, error) {
	domains, err := s.domains.List(ctx, nil)
	if err != nil {
		return nil, err
	}
	entries, err := s.spamLists.ListAll(ctx)
	if err != nil {
		return nil, err
	}
	data := engine.NewTemplateData(cfg, secrets, domains)
	data.SpamListEntries = engine.SpamListInfosFrom(entries)
	files, err := engine.Generate(data)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(files, func(f engine.GeneratedFile) bool {
		return !strings.HasPrefix(f.RelPath, "rspamd/")
	}), nil
}

// changedFilterFiles returns the files of the spam filter that differ from the ones on
// disk. If it can't, it has answered the request.
func (s *Server) changedFilterFiles(w http.ResponseWriter, r *http.Request) (changed []engine.GeneratedFile, diffs []engine.FileDiff, ok bool) {
	if s.cfg == nil || s.secrets == nil {
		respondError(w, r, http.StatusServiceUnavailable, "CONFIG_UNAVAILABLE",
			"Configuration not loaded on this server instance")
		return nil, nil, false
	}
	cfg, secrets, err := s.currentSettings()
	if err != nil {
		s.logger.Error("config: can't use the settings", "error", err)
		respondError(w, r, http.StatusUnprocessableEntity, "CONFIG_INVALID",
			"config.yaml or secrets.yaml has an error, nothing was changed. To see it, run on the server: sudo vectis config validate")
		return nil, nil, false
	}
	files, err := s.filterFiles(r.Context(), cfg, secrets)
	if err != nil {
		s.logger.Error("config: generate failed", "error", err)
		respondError(w, r, http.StatusInternalServerError, "GENERATE_ERROR",
			"Failed to generate the spam filter's files, nothing was changed")
		return nil, nil, false
	}
	diffs, err = engine.DiffFiles(s.genDir, files)
	if err != nil {
		s.logger.Error("config: diff failed", "error", err)
		respondError(w, r, http.StatusInternalServerError, "DIFF_ERROR",
			"Failed to compare config files")
		return nil, nil, false
	}
	for _, f := range files {
		if slices.ContainsFunc(diffs, func(d engine.FileDiff) bool { return d.RelPath == f.RelPath }) {
			changed = append(changed, f)
		}
	}
	return changed, diffs, true
}

// handleConfigDiff shows what handleConfigApply would change.
func (s *Server) handleConfigDiff(w http.ResponseWriter, r *http.Request) {
	_, diffs, ok := s.changedFilterFiles(w, r)
	if !ok {
		return
	}
	respond(w, r, http.StatusOK, configDiffResponse{
		HasChanges: len(diffs) > 0,
		Files:      diffs,
		Actions:    engine.DetermineActions(diffs),
	})
}

// handleConfigApply brings the files of the spam filter up to date and has Rspamd load them.
func (s *Server) handleConfigApply(w http.ResponseWriter, r *http.Request) {
	changed, diffs, ok := s.changedFilterFiles(w, r)
	if !ok {
		return
	}
	if err := engine.WriteFiles(s.genDir, changed); err != nil {
		s.logger.Error("config apply: write failed", "error", err)
		respondError(w, r, http.StatusInternalServerError, "WRITE_ERROR",
			"Failed to write config files")
		return
	}

	// Rspamd loads the files even if none of them changed: it may have missed an earlier
	// change. The orchestrator does it, this container has no docker socket.
	actions := engine.DetermineActions(diffs)
	for i := range actions {
		if a := &actions[i]; a.Service == "rspamd" && a.Action == "none" {
			a.Action, a.Reason = "reload", "requested"
		}
	}
	results := s.reloadServices(r.Context(), actions)
	success := len(results) > 0 && !slices.ContainsFunc(results, func(res engine.ReloadResult) bool { return !res.Success })

	// Audit log.
	adminID := getAdminID(r.Context())
	ip := clientIP(r)
	s.audit.Log(r.Context(), &adminID, "config.apply", "config", nil,
		map[string]any{"files_written": len(changed), "diffs": len(diffs), "success": success}, &ip)

	respond(w, r, http.StatusOK, configApplyResponse{
		FilesWritten: len(changed),
		Diffs:        diffs,
		Actions:      actions,
		Results:      results,
		Success:      success,
	})
}
