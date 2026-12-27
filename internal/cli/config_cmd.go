package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/Veltara-Works/vectis/internal/config"
	"github.com/Veltara-Works/vectis/internal/engine"
	"github.com/Veltara-Works/vectis/internal/repository"
	"github.com/Veltara-Works/vectis/internal/version"
)

// configCmd is the parent command for configuration-related subcommands.
var configCmd = &cobra.Command{
	Use:   "config",
	Short: "Configuration management commands",
}

// validateCmd loads config.yaml and secrets.yaml from --config-dir,
// runs validation, and reports the results.
var validateCmd = &cobra.Command{
	Use:   "validate",
	Short: "Validate configuration and secrets files",
	Long: `Load config.yaml and secrets.yaml from the configuration directory,
parse them with strict field checking, and report any errors.

Exit codes:
  0  Configuration is valid
  1  File error (missing file, unreadable, bad YAML syntax)
  2  Validation errors (invalid field values)`,
	RunE: runValidate,
}

// diffCmd compares generated configs against what's on disk.
var diffCmd = &cobra.Command{
	Use:   "diff",
	Short: "Show pending configuration changes",
	Long: `Load config.yaml, secrets.yaml, and query Postgres for domains,
generate expected config files, and compare against what's currently
on disk at the output directory.

Exit codes:
  0  No changes pending
  1  Changes pending
  2  Validation error`,
	RunE: runDiff,
}

// applyCmd generates and writes config files, then reloads/restarts services.
var applyCmd = &cobra.Command{
	Use:   "apply",
	Short: "Apply configuration changes",
	Long: `Load config.yaml, secrets.yaml, and query Postgres for domains,
generate config files, write them to the output directory, and
reload/restart services as needed.

Exit codes:
  0  Success (all files written, all services reloaded)
  1  Partial failure (some service actions failed)
  2  Validation error`,
	RunE: runApply,
}

// defaultOutputDir is the default directory for generated config files
// (per-service configs, bind-mounted into containers).
const defaultOutputDir = "/var/vectis/generated"

// composeRelPath is the generated file that is the docker-compose.yml.
const composeRelPath = "docker-compose.yml"

// splitCompose partitions generated files into the docker-compose.yml and the
// rest (per-service configs).
func splitCompose(files []engine.GeneratedFile) (compose, rest []engine.GeneratedFile) {
	for _, f := range files {
		if f.RelPath == composeRelPath {
			compose = append(compose, f)
		} else {
			rest = append(rest, f)
		}
	}
	return compose, rest
}

// carryLiveImagePins copies the live compose's `@sha256` image pins onto the
// rendered docker-compose.yml in files (#262), so diff and apply compare and
// write the pinned form `vectis update apply` left behind instead of silently
// un-pinning every vectis-* image. Returns the services whose pin could not be
// carried because the rendered image tag differs from the live one (a CLI of
// another version); a service removed from the rendered compose is not one. A
// missing live compose is not an error (fresh install).
func carryLiveImagePins(configDir string, files []engine.GeneratedFile) (uncarried []string, err error) {
	cur, err := os.ReadFile(filepath.Join(configDir, composeRelPath))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read live compose: %w", err)
	}
	for i := range files {
		if files[i].RelPath == composeRelPath {
			files[i].Content = engine.CarryComposeImagePins(files[i].Content, cur)
			uncarried = engine.UncarriedComposeImagePins(files[i].Content, cur)
		}
	}
	return uncarried, nil
}

// diffAllFiles diffs per-service configs against the bind-mounted genDir and
// the docker-compose.yml against configDir (where `vectis install` and the
// orchestrator keep the LIVE compose). Diffing the compose against the genDir
// copy was the bug behind the two-compose-path split-brain: the running stack
// reads {configDir}/docker-compose.yml, never {genDir}/docker-compose.yml, so
// apply's compose changes were invisible. See
// feedback_vectis_cli_db_and_sidecar_compose_gaps (gap #3).
func diffAllFiles(genDir, configDir string, files []engine.GeneratedFile) ([]engine.FileDiff, error) {
	compose, rest := splitCompose(files)
	diffs, err := engine.DiffFiles(genDir, rest)
	if err != nil {
		return nil, err
	}
	composeDiffs, err := engine.DiffFiles(configDir, compose)
	if err != nil {
		return nil, err
	}
	return append(diffs, composeDiffs...), nil
}

// composeChanged reports whether the docker-compose.yml is among the diffs.
// Compose-level settings (container environment, healthchecks, resource
// limits, optional services) only take effect when the affected containers
// are recreated, which apply's reload/restart actions do not do.
func composeChanged(diffs []engine.FileDiff) bool {
	for _, d := range diffs {
		if d.RelPath == composeRelPath {
			return true
		}
	}
	return false
}

// writeAllFiles writes per-service configs to genDir and the docker-compose.yml
// to BOTH genDir (back-compat for tools/readers that still look there) and
// configDir (the canonical, LIVE compose the running stack actually uses).
func writeAllFiles(genDir, configDir string, files []engine.GeneratedFile) error {
	if err := engine.WriteFiles(genDir, files); err != nil {
		return err
	}
	compose, _ := splitCompose(files)
	return engine.WriteFiles(configDir, compose)
}

// validateResult is the JSON-serialisable output of the validate command.
type validateResult struct {
	Valid    bool            `json:"valid"`
	Errors   []validateError `json:"errors,omitempty"`
	Warnings []validateError `json:"warnings,omitempty"`
}

type validateError struct {
	Field   string `json:"field"`
	Message string `json:"message"`
}

func runValidate(cmd *cobra.Command, args []string) error {
	configDir, err := cmd.Flags().GetString("config-dir")
	if err != nil {
		return err
	}
	jsonOutput, err := cmd.Flags().GetBool("json")
	if err != nil {
		return err
	}

	// Load both files. A file-level error (missing, unreadable, bad YAML)
	// is reported immediately and exits with code 1.
	cfg, secrets, err := config.LoadAll(configDir)
	if err != nil {
		if jsonOutput {
			result := validateResult{
				Valid: false,
				Errors: []validateError{
					{Field: "file", Message: err.Error()},
				},
			}
			out, _ := json.MarshalIndent(result, "", "  ")
			fmt.Fprintln(cmd.OutOrStdout(), string(out))
		} else {
			fmt.Fprintf(cmd.ErrOrStderr(), "Error: %s\n", err)
		}
		os.Exit(1)
		return nil // unreachable, but keeps the compiler happy
	}

	// Run semantic validation on the loaded configuration.
	var errs []validateError
	errs = append(errs, validateConfig(cfg)...)
	errs = append(errs, validateSecrets(secrets)...)
	warns := validateWarnings(cfg, secrets)

	if len(errs) > 0 {
		if jsonOutput {
			result := validateResult{Valid: false, Errors: errs, Warnings: warns}
			out, _ := json.MarshalIndent(result, "", "  ")
			fmt.Fprintln(cmd.OutOrStdout(), string(out))
		} else {
			fmt.Fprintf(cmd.ErrOrStderr(), "Configuration has %d validation error(s):\n", len(errs))
			printValidateList(cmd.ErrOrStderr(), errs)
			if len(warns) > 0 {
				fmt.Fprintf(cmd.ErrOrStderr(), "and %d warning(s):\n", len(warns))
				printValidateList(cmd.ErrOrStderr(), warns)
			}
		}
		os.Exit(2)
		return nil
	}

	// All good, possibly with warnings.
	if jsonOutput {
		result := validateResult{Valid: true, Warnings: warns}
		out, _ := json.MarshalIndent(result, "", "  ")
		fmt.Fprintln(cmd.OutOrStdout(), string(out))
	} else if len(warns) > 0 {
		fmt.Fprintf(cmd.OutOrStdout(), "Configuration is valid, with %d warning(s):\n", len(warns))
		printValidateList(cmd.OutOrStdout(), warns)
	} else {
		fmt.Fprintln(cmd.OutOrStdout(), "Configuration is valid")
	}
	return nil
}

// ---------------------------------------------------------------------------
// Validation helpers
// ---------------------------------------------------------------------------

func validateConfig(cfg *config.VectisConfig) []validateError {
	var errs []validateError

	if cfg.Hostname == "" {
		errs = append(errs, validateError{
			Field:   "hostname",
			Message: "must not be empty",
		})
	}

	// TLS
	switch cfg.TLS.Provider {
	case "letsencrypt":
		if cfg.TLS.Email == "" {
			errs = append(errs, validateError{
				Field:   "tls.email",
				Message: "required when tls.provider is letsencrypt",
			})
		}
	case "custom":
		if cfg.TLS.CertPath == "" {
			errs = append(errs, validateError{
				Field:   "tls.cert_path",
				Message: "required when tls.provider is custom",
			})
		}
		if cfg.TLS.KeyPath == "" {
			errs = append(errs, validateError{
				Field:   "tls.key_path",
				Message: "required when tls.provider is custom",
			})
		}
	case "":
		errs = append(errs, validateError{
			Field:   "tls.provider",
			Message: "must not be empty (use letsencrypt or custom)",
		})
	default:
		errs = append(errs, validateError{
			Field:   "tls.provider",
			Message: fmt.Sprintf("unknown provider %q (use letsencrypt or custom)", cfg.TLS.Provider),
		})
	}

	// Resources profile
	switch cfg.Resources.Profile {
	case "dev", "small", "production", "enterprise":
		// ok
	default:
		errs = append(errs, validateError{
			Field:   "resources.profile",
			Message: fmt.Sprintf("unknown profile %q (use dev, small, production, or enterprise)", cfg.Resources.Profile),
		})
	}

	// ClamAV profile
	switch cfg.ClamAV.Profile {
	case "none", "dev", "small", "production", "enterprise":
		// ok
	default:
		errs = append(errs, validateError{
			Field:   "clamav.profile",
			Message: fmt.Sprintf("unknown profile %q (use none, dev, small, production, or enterprise)", cfg.ClamAV.Profile),
		})
	}

	// Rspamd thresholds
	if cfg.Rspamd.SpamThreshold <= 0 {
		errs = append(errs, validateError{
			Field:   "rspamd.spam_threshold",
			Message: "must be greater than 0",
		})
	}
	if cfg.Rspamd.RejectThreshold <= 0 {
		errs = append(errs, validateError{
			Field:   "rspamd.reject_threshold",
			Message: "must be greater than 0",
		})
	}

	// Postfix
	if cfg.Postfix.MessageSizeLimit <= 0 {
		errs = append(errs, validateError{
			Field:   "postfix.message_size_limit",
			Message: "must be greater than 0",
		})
	}
	// Shared with config.ValidateConfig. The header names land in a Postfix
	// regexp map.
	shared := &config.ValidationResult{}
	config.ValidateStripHeaders("postfix.strip_submission_extra_headers", cfg.Postfix.StripSubmissionExtraHeaders, shared)
	config.ValidateSenderCheck(cfg.Postfix, shared)
	for _, e := range shared.Errors {
		errs = append(errs, validateError{Field: e.Field, Message: e.Message})
	}

	// Dovecot
	if cfg.Dovecot.MailLocation == "" {
		errs = append(errs, validateError{
			Field:   "dovecot.mail_location",
			Message: "must not be empty",
		})
	}
	if cfg.Dovecot.QuotaDefaultMB <= 0 {
		errs = append(errs, validateError{
			Field:   "dovecot.quota_default_mb",
			Message: "must be greater than 0",
		})
	}

	// Backup
	if cfg.Backup.Enabled && cfg.Backup.Schedule == "" {
		errs = append(errs, validateError{
			Field:   "backup.schedule",
			Message: "required when backup is enabled",
		})
	}
	if cfg.Backup.Enabled && cfg.Backup.RetainDays < 0 {
		errs = append(errs, validateError{
			Field:   "backup.retain_days",
			Message: "must not be negative (0 = keep all) when backup is enabled",
		})
	}
	if cfg.Backup.Timezone != "" {
		if _, err := time.LoadLocation(cfg.Backup.Timezone); err != nil {
			errs = append(errs, validateError{
				Field:   "backup.timezone",
				Message: fmt.Sprintf("unknown IANA timezone %q (e.g. \"Australia/Sydney\", \"UTC\")", cfg.Backup.Timezone),
			})
		}
	}

	// Logging
	switch cfg.Logging.Level {
	case "debug", "info", "warn", "error":
		// ok
	case "":
		errs = append(errs, validateError{
			Field:   "logging.level",
			Message: "must not be empty (use debug, info, warn, or error)",
		})
	default:
		errs = append(errs, validateError{
			Field:   "logging.level",
			Message: fmt.Sprintf("unknown level %q (use debug, info, warn, or error)", cfg.Logging.Level),
		})
	}

	// Admin
	if cfg.Admin.ListenAddr == "" {
		errs = append(errs, validateError{
			Field:   "admin.listen_addr",
			Message: "must not be empty",
		})
	}
	if cfg.Admin.SessionTTLHours <= 0 {
		errs = append(errs, validateError{
			Field:   "admin.session_ttl_hours",
			Message: "must be greater than 0",
		})
	}

	return errs
}

func validateSecrets(secrets *config.VectisSecrets) []validateError {
	var errs []validateError

	// Database
	if secrets.Database.Host == "" {
		errs = append(errs, validateError{Field: "database.host", Message: "must not be empty"})
	}
	if secrets.Database.Port <= 0 || secrets.Database.Port > 65535 {
		errs = append(errs, validateError{Field: "database.port", Message: "must be between 1 and 65535"})
	}
	if secrets.Database.Name == "" {
		errs = append(errs, validateError{Field: "database.name", Message: "must not be empty"})
	}
	if secrets.Database.APIUser == "" {
		errs = append(errs, validateError{Field: "database.api_user", Message: "must not be empty"})
	}
	if secrets.Database.APIPassword == "" {
		errs = append(errs, validateError{Field: "database.api_password", Message: "must not be empty"})
	}
	if secrets.Database.PostfixUser == "" {
		errs = append(errs, validateError{Field: "database.postfix_user", Message: "must not be empty"})
	}
	if secrets.Database.PostfixPassword == "" {
		errs = append(errs, validateError{Field: "database.postfix_password", Message: "must not be empty"})
	}
	if secrets.Database.DovecotUser == "" {
		errs = append(errs, validateError{Field: "database.dovecot_user", Message: "must not be empty"})
	}
	if secrets.Database.DovecotPassword == "" {
		errs = append(errs, validateError{Field: "database.dovecot_password", Message: "must not be empty"})
	}

	// Valkey
	if secrets.Valkey.Host == "" {
		errs = append(errs, validateError{Field: "valkey.host", Message: "must not be empty"})
	}
	if secrets.Valkey.Port <= 0 || secrets.Valkey.Port > 65535 {
		errs = append(errs, validateError{Field: "valkey.port", Message: "must be between 1 and 65535"})
	}
	if secrets.Valkey.Password == "" {
		errs = append(errs, validateError{Field: "valkey.password", Message: "must not be empty"})
	}

	// API
	if secrets.API.Secret == "" {
		errs = append(errs, validateError{Field: "api.secret", Message: "must not be empty"})
	} else if len(secrets.API.Secret) < 32 {
		errs = append(errs, validateError{Field: "api.secret", Message: "must be at least 32 characters long"})
	}
	if secrets.API.AdminEmail == "" {
		errs = append(errs, validateError{Field: "api.admin_email", Message: "must not be empty"})
	}
	if secrets.API.AdminPassword == "" {
		errs = append(errs, validateError{Field: "api.admin_password", Message: "must not be empty"})
	}

	// Orchestrator
	if secrets.Orchestrator.Token == "" {
		errs = append(errs, validateError{Field: "orchestrator.token", Message: "must not be empty"})
	}

	// DKIM
	if secrets.DKIM.KeyBasePath == "" {
		errs = append(errs, validateError{Field: "dkim.key_base_path", Message: "must not be empty"})
	}

	// Rspamd: the optional operator Spamhaus DQS key (#260). A malformed key is
	// dropped at render time, so the operator must hear about it here too.
	if secrets.Rspamd.SpamhausDQSKey != "" && secrets.Rspamd.DQSKey() == "" {
		errs = append(errs, validateError{Field: "rspamd.spamhaus_dqs_key", Message: config.SpamhausDQSKeyFormatError})
	}

	return errs
}

// validateWarnings returns the advisory findings of the shared config
// validators (such as the bring-your-own-key Spamhaus notice, #260). The CLI's
// own checks above produce the errors; warnings never change the exit code.
func validateWarnings(cfg *config.VectisConfig, secrets *config.VectisSecrets) []validateError {
	var warns []validateError
	for _, r := range []*config.ValidationResult{config.ValidateConfig(cfg), config.ValidateSecrets(secrets)} {
		for _, w := range r.Warnings {
			warns = append(warns, validateError{Field: w.Field, Message: w.Message})
		}
	}
	return warns
}

// printValidateList writes one "  - field: message" line per entry.
func printValidateList(w io.Writer, items []validateError) {
	for _, e := range items {
		fmt.Fprintf(w, "  - %s: %s\n", e.Field, e.Message)
	}
}

// ---------------------------------------------------------------------------
// config diff
// ---------------------------------------------------------------------------

// diffResult is the JSON-serialisable output of the diff command.
type diffResult struct {
	HasChanges bool                   `json:"has_changes"`
	Files      []engine.FileDiff      `json:"files"`
	Actions    []engine.ServiceAction `json:"actions"`
	Recreate   recreatePlan           `json:"recreate"`
}

func runDiff(cmd *cobra.Command, args []string) error {
	jsonOutput, _ := cmd.Flags().GetBool("json")
	outputDir, _ := cmd.Flags().GetString("output-dir")

	cfg, secrets, err := loadConfigAndSecrets(cmd)
	if err != nil {
		return err
	}

	// Validate config.
	var valErrs []validateError
	valErrs = append(valErrs, validateConfig(cfg)...)
	valErrs = append(valErrs, validateSecrets(secrets)...)
	if len(valErrs) > 0 {
		if jsonOutput {
			result := validateResult{Valid: false, Errors: valErrs}
			out, _ := json.MarshalIndent(result, "", "  ")
			fmt.Fprintln(cmd.OutOrStdout(), string(out))
		} else {
			fmt.Fprintf(cmd.ErrOrStderr(), "Configuration has %d validation error(s):\n", len(valErrs))
			for _, e := range valErrs {
				fmt.Fprintf(cmd.ErrOrStderr(), "  - %s: %s\n", e.Field, e.Message)
			}
		}
		os.Exit(2)
		return nil
	}

	// Query domains from Postgres.
	domains, err := fetchDomains(cmd)
	if err != nil {
		return err
	}

	// Generate expected configs.
	data := engine.NewTemplateData(cfg, secrets, domains)
	data.SpamListEntries = fetchSpamListEntries(cmd)
	files, err := engine.Generate(data)
	if err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Error: template generation failed: %s\n", err)
		os.Exit(1)
		return nil
	}

	// Compare against disk (compose against configDir, configs against genDir),
	// with the live image pins carried over so they don't show as a change.
	configDir, _ := cmd.Flags().GetString("config-dir")
	if _, err := carryLiveImagePins(configDir, files); err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Error: %s\n", err)
		os.Exit(1)
		return nil
	}
	live, rendered, err := liveAndRenderedCompose(configDir, files)
	if err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Error: %s\n", err)
		os.Exit(1)
		return nil
	}
	if mm, err := engine.ComposeImageTagMismatches(rendered, live); err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Warning: can't compare image tags with the running stack (%s); `vectis config apply` will refuse.\n", err)
	} else if len(mm) > 0 {
		fmt.Fprintf(cmd.ErrOrStderr(), "Warning: this CLI (%s) renders different image tags than the running stack: %s.\n"+
			"`vectis config apply` will refuse; use the CLI that matches the running release.\n", version.Version, strings.Join(mm, ", "))
	}

	// Preview the containers config apply would recreate (#262), the same way
	// apply works them out (including any pinning), before diffing the files,
	// so the compose diff and the recreate list match what apply will do.
	pending, err := readRecreatePending(configDir)
	if err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Error: %s. `vectis config apply` refuses until %s is fixed or removed (it lists containers still to recreate).\n",
			err, filepath.Join(configDir, recreatePendingFile))
		os.Exit(1)
		return nil
	}
	plan, pinErr, err := finalRecreatePlan(files, live, pending)
	if err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Error: %s\n", err)
		os.Exit(1)
		return nil
	}
	if pinErr != nil && !plan.empty() {
		fmt.Fprintf(cmd.ErrOrStderr(), "Warning: %s; `vectis config apply` will refuse.\n", pinErr)
	}

	diffs, err := diffAllFiles(outputDir, configDir, files)
	if err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Error: diff failed: %s\n", err)
		os.Exit(1)
		return nil
	}

	// Determine service actions.
	actions := supersedeActions(engine.DetermineActions(diffs), plan)

	hasChanges := len(diffs) > 0 || !plan.empty()

	if jsonOutput {
		result := diffResult{
			HasChanges: hasChanges,
			Files:      diffs,
			Actions:    actions,
			Recreate:   plan,
		}
		out, _ := json.MarshalIndent(result, "", "  ")
		fmt.Fprintln(cmd.OutOrStdout(), string(out))
	} else {
		if !hasChanges {
			fmt.Fprintln(cmd.OutOrStdout(), "No configuration changes pending.")
		} else {
			fmt.Fprintf(cmd.OutOrStdout(), "%d file(s) changed:\n", len(diffs))
			for _, d := range diffs {
				fmt.Fprintf(cmd.OutOrStdout(), "  [%s] %s\n", d.Status, d.RelPath)
			}
			fmt.Fprintln(cmd.OutOrStdout())
			fmt.Fprintln(cmd.OutOrStdout(), "Service actions required:")
			for _, a := range actions {
				if a.Action == "none" {
					continue
				}
				fmt.Fprintf(cmd.OutOrStdout(), "  %s: %s", a.Service, a.Action)
				if a.Reason != "" {
					fmt.Fprintf(cmd.OutOrStdout(), " (due to: %s)", a.Reason)
				}
				fmt.Fprintln(cmd.OutOrStdout())
			}
			if !plan.empty() || plan.OrchestratorChanged {
				fmt.Fprintln(cmd.OutOrStdout())
				fmt.Fprintln(cmd.OutOrStdout(), "Containers to recreate (compose-level changes):")
				printRecreatePlan(cmd, plan)
			}
		}
	}

	if hasChanges {
		os.Exit(1)
	}
	return nil
}

// ---------------------------------------------------------------------------
// config apply
// ---------------------------------------------------------------------------

// applyResult is the JSON-serialisable output of the apply command.
type applyResult struct {
	FilesWritten int                    `json:"files_written"`
	Diffs        []engine.FileDiff      `json:"diffs"`
	Actions      []engine.ServiceAction `json:"actions"`
	Results      []engine.ReloadResult  `json:"results,omitempty"`
	Recreate     *recreateOutcome       `json:"recreate,omitempty"`
	Success      bool                   `json:"success"`
}

func runApply(cmd *cobra.Command, args []string) error {
	jsonOutput, _ := cmd.Flags().GetBool("json")
	dryRun, _ := cmd.Flags().GetBool("dry-run")
	outputDir, _ := cmd.Flags().GetString("output-dir")

	// --dry-run is equivalent to diff.
	if dryRun {
		return runDiff(cmd, args)
	}

	cfg, secrets, err := loadConfigAndSecrets(cmd)
	if err != nil {
		return err
	}

	// Validate config.
	var valErrs []validateError
	valErrs = append(valErrs, validateConfig(cfg)...)
	valErrs = append(valErrs, validateSecrets(secrets)...)
	if len(valErrs) > 0 {
		if jsonOutput {
			result := validateResult{Valid: false, Errors: valErrs}
			out, _ := json.MarshalIndent(result, "", "  ")
			fmt.Fprintln(cmd.OutOrStdout(), string(out))
		} else {
			fmt.Fprintf(cmd.ErrOrStderr(), "Configuration has %d validation error(s):\n", len(valErrs))
			for _, e := range valErrs {
				fmt.Fprintf(cmd.ErrOrStderr(), "  - %s: %s\n", e.Field, e.Message)
			}
		}
		os.Exit(2)
		return nil
	}

	// Query domains from Postgres.
	domains, err := fetchDomains(cmd)
	if err != nil {
		return err
	}

	// Generate expected configs.
	data := engine.NewTemplateData(cfg, secrets, domains)
	data.SpamListEntries = fetchSpamListEntries(cmd)
	files, err := engine.Generate(data)
	if err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Error: template generation failed: %s\n", err)
		os.Exit(1)
		return nil
	}

	configDir, _ := cmd.Flags().GetString("config-dir")
	var res *orchReservation
	fail := func(code int, format string, a ...any) error {
		res.release()
		fmt.Fprintf(cmd.ErrOrStderr(), "Error: "+format+"\n", a...)
		os.Exit(code)
		return nil
	}

	// One config apply at a time: it writes the live compose and configs, and
	// the orchestrator then recreates containers from them (#262).
	unlock, err := lockConfigApply(configDir)
	if err != nil {
		return fail(1, "%s", err)
	}
	defer unlock()

	// Reserve the orchestrator before reading the live compose, so no update,
	// rollback or self-replace can start while this run plans, writes and
	// recreates. An unreachable orchestrator is fine as long as nothing needs
	// recreating (checked below).
	res, err = reserveOrchestrator(cmd)
	if err != nil {
		return fail(1, "%s. Nothing was written.", err)
	}

	// Keep the image digest pins `vectis update apply` wrote (#262): the
	// templates render images by tag only, and writing that over the live
	// compose would un-pin every vectis-* image.
	if _, err := carryLiveImagePins(configDir, files); err != nil {
		return fail(1, "%s", err)
	}
	live, rendered, err := liveAndRenderedCompose(configDir, files)
	if err != nil {
		return fail(1, "%s", err)
	}

	// Versions change only through `vectis update apply` (snapshot, migrations,
	// orchestrator self-replace). A CLI of another release renders other image
	// tags; writing them, let alone recreating from them, would bypass all that.
	mm, err := engine.ComposeImageTagMismatches(rendered, live)
	if err != nil {
		return fail(1, "can't compare image tags with the running stack: %s. Nothing was written.", err)
	}
	if len(mm) > 0 {
		return fail(2, "this CLI (%s) renders different image tags than the running stack: %s.\n"+
			"Nothing was written. Use the vectis CLI that matches the running release; change versions with `vectis update apply`.",
			version.Version, strings.Join(mm, ", "))
	}

	// Work out which containers need recreating for compose-level changes.
	pending, err := readRecreatePending(configDir)
	if err != nil {
		// Ignoring it would silently drop containers still waiting for a recreate.
		return fail(1, "%s. Inspect %s (it lists containers still to recreate); remove it to discard them. Nothing was written.",
			err, filepath.Join(configDir, recreatePendingFile))
	}
	plan, pinErr, err := finalRecreatePlan(files, live, pending)
	if err != nil {
		return fail(1, "%s. Nothing was written.", err)
	}
	if !plan.empty() {
		// The orchestrator does the recreate: it must be reachable and reserved.
		if res == nil {
			return fail(1, "containers need recreating (%s) but the orchestrator is unreachable. Nothing was written.",
				strings.Join(append(append([]string(nil), plan.Services...), plan.Removed...), ", "))
		}
		if pinErr != nil {
			return fail(1, "%s. Nothing was written.", pinErr)
		}
		// Record the work before the first live write, so an interruption
		// anywhere after this point is retried by the next config apply.
		if err := writeRecreatePending(configDir, plan); err != nil {
			return fail(1, "record pending recreate: %s. Nothing was written.", err)
		}
	}

	// Diff to know what changed (compose against configDir, configs against
	// genDir — see diffAllFiles).
	diffs, err := diffAllFiles(outputDir, configDir, files)
	if err != nil {
		return fail(1, "diff failed: %s", err)
	}
	var backup string
	if composeChanged(diffs) {
		if backup, err = backupLiveCompose(configDir, live, time.Now()); err != nil {
			return fail(1, "back up docker-compose.yml: %s", err)
		}
	}

	// Write files: per-service configs to genDir; docker-compose.yml to the
	// canonical configDir (and genDir) so apply updates the LIVE compose.
	if err := writeAllFiles(outputDir, configDir, files); err != nil {
		return fail(1, "write failed: %s", err)
	}

	// Write Docker secret files.
	secretsDir := filepath.Join(outputDir, "secrets")
	if err := engine.WriteSecrets(secretsDir, data); err != nil {
		return fail(1, "write secrets failed: %s", err)
	}

	// Determine and execute service actions. A service being recreated skips
	// its reload/restart: the recreate starts it on the new configs.
	actions := supersedeActions(engine.DetermineActions(diffs), plan)
	results := engine.ExecuteActions(actions)

	// Check for partial failures.
	allSuccess := true
	for _, r := range results {
		if !r.Success {
			allSuccess = false
			break
		}
	}

	// Recreate the containers whose compose block changed.
	var recreate *recreateOutcome
	if !plan.empty() || plan.OrchestratorChanged {
		recreate = &recreateOutcome{Plan: plan, Backup: backup}
	}
	if !plan.empty() {
		result, err := runRecreate(res, configDir, plan)
		recreate.Result = result
		if err != nil {
			recreate.Error = err.Error()
			allSuccess = false
		} else if !result.Success {
			allSuccess = false
		}
	} else {
		res.release() // nothing to recreate: hand the orchestrator back
	}

	if jsonOutput {
		result := applyResult{
			FilesWritten: len(files),
			Diffs:        diffs,
			Actions:      actions,
			Results:      results,
			Recreate:     recreate,
			Success:      allSuccess,
		}
		out, _ := json.MarshalIndent(result, "", "  ")
		fmt.Fprintln(cmd.OutOrStdout(), string(out))
	} else {
		fmt.Fprintf(cmd.OutOrStdout(), "Wrote %d config file(s) to %s\n", len(files), outputDir)
		if len(diffs) > 0 {
			fmt.Fprintf(cmd.OutOrStdout(), "%d file(s) changed:\n", len(diffs))
			for _, d := range diffs {
				fmt.Fprintf(cmd.OutOrStdout(), "  [%s] %s\n", d.Status, d.RelPath)
			}
		} else {
			fmt.Fprintln(cmd.OutOrStdout(), "No files changed.")
		}

		if recreate != nil {
			printRecreateOutcome(cmd, recreate)
		}

		if len(results) > 0 {
			fmt.Fprintln(cmd.OutOrStdout())
			fmt.Fprintln(cmd.OutOrStdout(), "Service actions:")
			for _, r := range results {
				status := "OK"
				if !r.Success {
					status = "FAILED"
				}
				fmt.Fprintf(cmd.OutOrStdout(), "  %s %s: %s\n", r.Service, r.Action, status)
				if r.Error != "" {
					fmt.Fprintf(cmd.OutOrStdout(), "    Error: %s\n", r.Error)
				}
			}
		}

		if allSuccess {
			fmt.Fprintln(cmd.OutOrStdout(), "\nConfiguration applied successfully.")
		} else {
			fmt.Fprintln(cmd.OutOrStdout(), "\nConfiguration applied with errors.")
		}
	}

	if !allSuccess {
		os.Exit(1)
	}
	return nil
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// loadConfigAndSecrets loads both config.yaml and secrets.yaml from the --config-dir flag.
func loadConfigAndSecrets(cmd *cobra.Command) (*config.VectisConfig, *config.VectisSecrets, error) {
	configDir, err := cmd.Flags().GetString("config-dir")
	if err != nil {
		return nil, nil, err
	}

	cfg, secrets, err := config.LoadAll(configDir)
	if err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Error: %s\n", err)
		os.Exit(1)
	}
	return cfg, secrets, nil
}

// fetchDomains connects to the database and retrieves all domains.
func fetchDomains(cmd *cobra.Command) ([]repository.Domain, error) {
	pool, _, cleanup := connectDB(cmd)
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	repo := repository.NewDomainRepo(pool)
	domains, err := repo.List(ctx, nil)
	if err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Error: failed to list domains: %s\n", err)
		os.Exit(1)
	}
	return domains, nil
}

// fetchSpamListEntries connects to the database and retrieves all per-domain
// allow/block entries for rspamd map generation. Best-effort: when the
// table does not yet exist (pre-migration 000016) the error is logged and
// an empty slice returned, so `vectis config diff/apply` still works on
// older schemas.
func fetchSpamListEntries(cmd *cobra.Command) []engine.SpamListInfo {
	pool, _, cleanup := connectDB(cmd)
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	repo := repository.NewSpamListRepo(pool)
	entries, err := repo.ListAll(ctx)
	if err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Warning: failed to load spam list entries (advanced spam config will be empty): %s\n", err)
		return nil
	}
	return engine.SpamListInfosFrom(entries)
}

func init() {
	// Diff flags.
	diffCmd.Flags().String("output-dir", defaultOutputDir, "Output directory for generated config files")
	diffCmd.Flags().String("db-host", "", "Override database host for connection (templates still use secrets.yaml value)")

	// Apply flags.
	applyCmd.Flags().String("output-dir", defaultOutputDir, "Output directory for generated config files")
	applyCmd.Flags().Bool("dry-run", false, "Show what would change without applying (equivalent to diff)")
	applyCmd.Flags().String("db-host", "", "Override database host for connection (templates still use secrets.yaml value)")

	configCmd.AddCommand(validateCmd)
	configCmd.AddCommand(diffCmd)
	configCmd.AddCommand(applyCmd)
	RootCmd.AddCommand(configCmd)
}
