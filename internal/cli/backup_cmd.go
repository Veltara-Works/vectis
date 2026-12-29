package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/Veltara-Works/vectis/internal/backup"
	"github.com/Veltara-Works/vectis/internal/engine"
	"github.com/Veltara-Works/vectis/internal/logging"
	"github.com/Veltara-Works/vectis/internal/orchestrator"
	"github.com/Veltara-Works/vectis/internal/version"
)

// apiContainerName is the container that mounts both the mail-data volume and
// can reach Postgres over the Docker network — the only place a FULL backup
// (including mail) can run.
const apiContainerName = "vectis-api"

// hostBackupsDir is the only host directory a container-reported backup path is
// allowed to resolve to.
const hostBackupsDir = "/var/vectis/backups"

// safeBackupPath confines a backup path reported by the api container to
// hostBackupsDir. res.Path comes from the container's JSON stdout and
// dockerCopyFromAPI writes to it as root, so an attacker with code-exec inside
// the api container (or a malicious image) could otherwise clobber arbitrary
// host files (audit E-L3).
func safeBackupPath(p string) (string, error) {
	clean := filepath.Clean(p)
	if !filepath.IsAbs(clean) {
		return "", fmt.Errorf("backup path %q is not absolute", p)
	}
	if clean != hostBackupsDir && !strings.HasPrefix(clean, hostBackupsDir+string(os.PathSeparator)) {
		return "", fmt.Errorf("backup path %q is outside %s", p, hostBackupsDir)
	}
	// filepath.Clean is lexical: it does NOT resolve symlinks. hostBackupsDir is
	// RW-bind-mounted into the api container, so a compromised container could
	// plant a symlink there and redirect the root `docker cp` to an arbitrary
	// host path (audit P2-2). Resolve the parent dir and re-check containment,
	// and refuse a destination that is itself a symlink. The parent may legitly
	// not exist yet on installs without the bind-mount — in that case there is
	// no symlink to abuse and the lexical containment above already holds.
	if resolvedParent, err := filepath.EvalSymlinks(filepath.Dir(clean)); err == nil {
		if resolvedParent != hostBackupsDir && !strings.HasPrefix(resolvedParent, hostBackupsDir+string(os.PathSeparator)) {
			return "", fmt.Errorf("backup path %q resolves outside %s", p, hostBackupsDir)
		}
	}
	if fi, err := os.Lstat(clean); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("backup path %q is a symlink", p)
	}
	return clean, nil
}

var backupCmd = &cobra.Command{
	Use:   "backup",
	Short: "Backup and restore commands",
}

var backupCreateCmd = &cobra.Command{
	Use:   "create",
	Short: "Create a backup (full when the stack is up; database/config/DKIM otherwise)",
	Long: "Creates a backup of the database, mailboxes, configuration, and DKIM keys.\n\n" +
		"By default, when the vectis-api container is running, this delegates to it via\n" +
		"`docker exec` for a FULL backup — the api container mounts the mail-data volume\n" +
		"and reaches Postgres over the Docker network, so the archive includes mail. The\n" +
		"file is written to /var/vectis/backups (bind-mounted from the host, so it shows\n" +
		"up in `vectis backup list`).\n\n" +
		"When the stack is down (a DR situation), it falls back to a host-local backup of\n" +
		"the database (dumped via `docker exec` into vectis-postgres as the superuser),\n" +
		"config, and DKIM keys — but NOT mail, which lives in a Docker volume the host\n" +
		"cannot read; it warns when it produces such a partial archive.\n\n" +
		"Use --db-host to force a host-side DB dump over TCP from a directly-reachable\n" +
		"Postgres (requires pg_dump on the host); this is always a host-local, partial\n" +
		"(no-mail) archive.",
	RunE: runBackupCreate,
}

var backupRestoreCmd = &cobra.Command{
	Use:   "restore <path>",
	Short: "Restore from a backup archive",
	Long: "Stops the services and restores a backup: the database, the configuration and the\n" +
		"DKIM keys are replaced with those from the backup, and its mail is added to the mail\n" +
		"on the server. Mail that is there already stays, so messages that were deleted or\n" +
		"moved since the backup come back. Requires the --confirm flag.",
	Args: cobra.ExactArgs(1),
	RunE: runBackupRestore,
}

var backupListCmd = &cobra.Command{
	Use:   "list",
	Short: "List available backups",
	RunE:  runBackupList,
}

var (
	backupOutput   string
	backupConfirm  bool
	backupDBHost   string
	backupSkipMail bool
)

func runBackupCreate(cmd *cobra.Command, args []string) error {
	quiet := isQuiet(cmd)
	jsonOutput, _ := cmd.Flags().GetBool("json")

	// Prefer a FULL backup. A host-run backup can only archive what lives on the
	// host filesystem; the maildirs live in the `mail-data` Docker volume,
	// mounted only INSIDE the containers, so a host-side run silently drops mail
	// — the half-right-is-wrong footgun. The full-coverage backup runs inside the
	// api container (it has the mail volume AND reaches Postgres over the Docker
	// network). When the operator hasn't explicitly opted into the host-side
	// direct-DB path (--db-host) and the api container is up, delegate to it via
	// `docker exec`. The archive lands in /var/vectis/backups, which the api
	// service bind-mounts from the host, so the file is visible on the host (and
	// to `vectis backup list`) afterwards. Only fall back to the host-local
	// config/DB/DKIM path when the stack is down — the DR case, where a host-side
	// capture is exactly what's wanted, and which warns it is partial. If
	// delegation is attempted but FAILS, surface the error rather than silently
	// producing a partial archive.
	if backupDBHost == "" && apiContainerRunning() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
		defer cancel()

		if !quiet {
			fmt.Fprintln(cmd.OutOrStdout(), "Creating full backup (via the vectis-api container)...")
		}

		res, err := delegateContainerBackup(ctx)
		if err != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "Error: full backup failed: %s\n", err)
			os.Exit(1)
		}

		path, pErr := safeBackupPath(res.Path)
		if pErr != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "Error: %s\n", pErr)
			os.Exit(1)
		}
		size := res.Size

		// The archive was written inside the api container. On current installs
		// the api service bind-mounts /var/vectis/backups from the host (enforced
		// by engine_test), so the file is already here at the same path. On older
		// installs generated without that bind-mount it is NOT — copy it out so
		// the reported path is genuinely host-accessible (and shows up in
		// `vectis backup list`). Without this we would report success for a file
		// the operator cannot reach. No-op on installs that already bind-mount.
		if _, statErr := os.Stat(path); statErr != nil {
			if cpErr := dockerCopyFromAPI(path, path); cpErr != nil {
				fmt.Fprintf(cmd.ErrOrStderr(),
					"Error: full backup was created inside the vectis-api container at %s, "+
						"but it is not visible on the host (the api service does not bind-mount "+
						"/var/vectis/backups) and could not be copied out: %s\n", path, cpErr)
				os.Exit(1)
			}
		}

		// Honour --output on the host: the archive now lives under
		// /var/vectis/backups on the host, so it is reachable here.
		if backupOutput != "" {
			if err := os.Rename(path, backupOutput); err != nil {
				if cpErr := copyBackupFile(path, backupOutput); cpErr != nil {
					fmt.Fprintf(cmd.ErrOrStderr(), "Error: failed to move backup to %s: %s\n", backupOutput, cpErr)
					os.Exit(1)
				}
				os.Remove(path)
			}
			path = backupOutput
			if info, _ := os.Stat(path); info != nil {
				size = info.Size()
			}
		}

		if jsonOutput {
			out, _ := json.MarshalIndent(map[string]any{
				"path":          path,
				"size":          size,
				"mail_included": res.MailIncluded,
			}, "", "  ")
			fmt.Fprintln(cmd.OutOrStdout(), string(out))
		} else if !quiet {
			fmt.Fprintf(cmd.OutOrStdout(), "\nBackup saved: %s (%s)\n", path, formatBytes(size))
			if !res.MailIncluded {
				fmt.Fprintln(cmd.OutOrStdout(), "Note: no mail captured — the mail-data volume is empty (no mailboxes have received mail yet).")
			}
		}
		return nil
	}

	// Host-local path: reached when the operator chose --db-host (a deliberate
	// host-side DB dump) or the stack is down. By default the host cannot resolve
	// the Docker-internal "postgres" hostname and may not have pg_dump installed,
	// so the Manager dumps the DB via `docker exec` as the superuser (nil pool, no
	// DB-backed job tracking). --db-host overrides this for operators whose
	// Postgres is directly reachable: it dumps over TCP as the app user instead.
	// The in-app/API scheduler keeps using the pool path. (Finding B follow-up —
	// the create-side twin of the restore fix; see
	// docs/notes/dr-drill-scenario-b-2026-05-30.md.)
	secrets, err := loadSecrets(cmd)
	if err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Error: %s\n", err)
		os.Exit(1)
	}

	logLevel := "info"
	if quiet {
		logLevel = "error"
	}
	logger := logging.NewLogger(logLevel)

	cfg := backup.DefaultConfig()
	cfg.DBName = secrets.Database.Name
	if backupDBHost != "" {
		// Operator opted into a directly-reachable Postgres: dump over TCP as the
		// app user from this host, instead of docker exec into the container.
		// Requires pg_dump on the host and network reach to the DB.
		cfg.DirectDB = true
		cfg.DBHost = backupDBHost
		cfg.DBPort = secrets.Database.Port
		cfg.DBUser = secrets.Database.APIUser
		cfg.DBPassword = secrets.Database.APIPassword
	} else {
		// Default host path: dump via docker exec as the superuser.
		cfg.SuperuserPassword = secrets.Database.SuperuserPassword
	}
	if secrets.DKIM.KeyBasePath != "" {
		cfg.DKIMDir = secrets.DKIM.KeyBasePath
	}
	if secrets.API.BackupEncryptionKey != "" {
		cfg.EncryptionKey = secrets.API.BackupEncryptionKey
	} else if secrets.API.Secret != "" {
		cfg.EncryptionKey = secrets.API.Secret
	}

	// A host-run backup can only archive what lives on the host filesystem. The
	// maildirs live in the `mail-data` Docker volume, mounted only INSIDE the
	// containers at cfg.MailDataDir — so a host backup captures no mail, the
	// half-right-is-wrong footgun that bites during a restore. The full-coverage
	// backup runs inside the api container (the scheduler, or
	// POST /api/v1/backup/create), where the volume is mounted and the DB is
	// dumped over TCP.
	//
	// Detection is by CONTENT, not mere existence: `vectis install` does
	// `mkdir -p /var/vectis/mail` on the host (install.sh), and the named volume
	// then shadows that dir inside the containers — so on a standard install the
	// host path EXISTS but is an empty shadow. os.Stat would give a false
	// "included"; we instead treat "no entries" (absent OR empty) as "no mail
	// captured". A non-Docker install with real mail on the host has entries and
	// correctly does not warn.
	mailIncluded := false
	if entries, readErr := os.ReadDir(cfg.MailDataDir); readErr == nil && len(entries) > 0 {
		mailIncluded = true
	}

	mgr := backup.NewManager(nil, logger, cfg)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()

	if !quiet {
		fmt.Fprintln(cmd.OutOrStdout(), "Creating backup...")
	}

	path, size, err := mgr.Create(ctx, nil)
	if err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Error: backup failed: %s\n", err)
		os.Exit(1)
	}

	// If --output is specified, move the backup file.
	if backupOutput != "" {
		if err := os.Rename(path, backupOutput); err != nil {
			// Rename may fail across filesystems; fall back to copy.
			if cpErr := copyBackupFile(path, backupOutput); cpErr != nil {
				fmt.Fprintf(cmd.ErrOrStderr(), "Error: failed to move backup to %s: %s\n", backupOutput, cpErr)
				os.Exit(1)
			}
			os.Remove(path)
		}
		path = backupOutput
		info, _ := os.Stat(path)
		if info != nil {
			size = info.Size()
		}
	}

	if jsonOutput {
		result := map[string]any{
			"path":          path,
			"size":          size,
			"mail_included": mailIncluded,
		}
		if !mailIncluded {
			result["warning"] = "maildirs not included — a host-run backup cannot access the mail-data volume; use the in-app scheduler or POST /api/v1/backup/create for a full backup"
		}
		out, _ := json.MarshalIndent(result, "", "  ")
		fmt.Fprintln(cmd.OutOrStdout(), string(out))
	} else if !quiet {
		fmt.Fprintf(cmd.OutOrStdout(), "\nBackup saved: %s (%s)\n", path, formatBytes(size))
	}

	// Always surface the partial-backup warning (even under --quiet): an operator
	// must never mistake a host-run config/DB-only archive for a full backup.
	if !mailIncluded {
		fmt.Fprintf(cmd.ErrOrStderr(),
			"\nWARNING: PARTIAL backup — no mailboxes captured.\n"+
				"  %s holds no mail on the host: it is the mail-data Docker volume, mounted\n"+
				"  only inside the containers (the host path is absent or an empty shadow), so\n"+
				"  this archive holds the database, config and DKIM keys but no mail. For a FULL\n"+
				"  backup use the in-app scheduler or POST /api/v1/backup/create, which run\n"+
				"  inside the api container.\n",
			cfg.MailDataDir)
	}

	return nil
}

func runBackupRestore(cmd *cobra.Command, args []string) error {
	backupPath := args[0]

	if !backupConfirm {
		fmt.Fprintln(cmd.ErrOrStderr(), "Error: restore is a destructive operation. Use --confirm to proceed.")
		os.Exit(2)
	}

	// Verify the file exists.
	if _, err := os.Stat(backupPath); err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Error: backup file not found: %s\n", backupPath)
		os.Exit(1)
	}

	// Reject incremental archives (BAK-1).
	if backup.IsIncrementalArchiveName(backupPath) {
		fmt.Fprintf(cmd.ErrOrStderr(), "Error: %s\n", backup.ErrIncrementalRestore)
		os.Exit(1)
	}

	// Restore runs WITHOUT a DB pool. On a real install the host cannot resolve
	// the Docker-internal "postgres" hostname (and during restore the DB has
	// just been stopped), so by default the Manager drives the DB via `docker
	// exec` as the superuser and skips DB-backed job tracking. The --db-host
	// flag opts into a TCP psql restore against a directly-reachable Postgres
	// instead (e.g. DR onto a fresh box). (Finding B, 2026-05-30 Scenario-B DR
	// drill — see docs/notes/dr-drill-scenario-b-2026-05-30.md.)
	secrets, err := loadSecrets(cmd)
	if err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Error: %s\n", err)
		os.Exit(1)
	}

	quiet := isQuiet(cmd)
	jsonOutput, _ := cmd.Flags().GetBool("json")

	logLevel := "info"
	if quiet {
		logLevel = "error"
	}
	logger := logging.NewLogger(logLevel)

	cfg := backup.DefaultConfig()
	cfg.DBName = secrets.Database.Name
	cfg = restoreDBConfig(cfg, backupDBHost, secrets.Database.Port, secrets.Database.SuperuserPassword)
	if secrets.DKIM.KeyBasePath != "" {
		cfg.DKIMDir = secrets.DKIM.KeyBasePath
	}
	if secrets.API.BackupEncryptionKey != "" {
		cfg.EncryptionKey = secrets.API.BackupEncryptionKey
	} else if secrets.API.Secret != "" {
		cfg.EncryptionKey = secrets.API.Secret
	}

	cfg.ValkeyPassword = secrets.Valkey.Password
	cfg.SkipMail = backupSkipMail

	mgr := backup.NewManager(nil, logger, cfg)

	unlock, err := lockConfigApply(cfg.ConfigDir)
	if err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Error: %s\n", err)
		os.Exit(1)
	}
	defer unlock()

	// After Ctrl-C or a lost connection, too, the restore has to end properly: it
	// starts the services again.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGPIPE)
	defer stop()
	defer context.AfterFunc(ctx, func() {
		fmt.Fprintln(cmd.ErrOrStderr(), "\nInterrupted. If the database isn't restored yet, nothing changes, otherwise the restore finishes. "+
			"Please wait until the services have started again.")
	})()
	ctx, cancel := context.WithTimeout(ctx, 12*time.Hour)
	defer cancel()

	if !quiet {
		fmt.Fprintf(cmd.OutOrStdout(), "Restoring from %s...\n", backupPath)
	}

	mailRestored, err := mgr.Restore(ctx, backupPath, nil)
	compose, _ := os.ReadFile(cfg.ComposePath) // the restored one
	running := engine.ComposeImageTag(compose)
	if errors.Is(err, backup.ErrConfigNotWritten) {
		fmt.Fprintf(cmd.ErrOrStderr(), "Error: the backup is restored and the services are running, but %s.\n"+
			"Until that is done, mail from the restored domains may go out unsigned. To finish, %s\n",
			err, howToFinish(version.Version, running))
		os.Exit(1)
	}
	if err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Error: restore failed: %s\n", err)
		os.Exit(1)
	}

	if jsonOutput {
		out, _ := json.MarshalIndent(map[string]any{
			"status":        "completed",
			"backup_path":   backupPath,
			"mail_restored": mailRestored,
		}, "", "  ")
		fmt.Fprintln(cmd.OutOrStdout(), string(out))
	} else if !quiet {
		fmt.Fprintln(cmd.OutOrStdout(), "\nRestore complete. All services restarted.")
		if !mailRestored && !backupSkipMail {
			fmt.Fprintln(cmd.OutOrStdout(), "This backup has no mail in it. The mail on the server is as it was.")
		}
		if order, cmpErr := orchestrator.CompareReleaseTags(running, version.Version); cmpErr == nil && order < 0 {
			fmt.Fprintf(cmd.OutOrStdout(), "The server runs %s now, the release the backup is from. "+
				"To update it, run: sudo vectis update plan && sudo vectis update apply\n", running)
		}
	}

	return nil
}

// restoreDBConfig applies the operator's --db-host choice to a restore Config.
//
// Empty dbHost keeps the default host path: load via `docker exec` into the
// vectis-postgres container as the superuser. A non-empty dbHost opts into a
// TCP psql restore against a directly-reachable Postgres (e.g. DR onto a fresh
// box) — connecting as the superuser, because loading a dump recreates
// superuser-owned objects such as the pgcrypto extension that the least-
// privilege app user cannot (2026-05-30 Scenario-B DR drill, Finding B). This
// differs from `backup create --db-host`, which dumps as the app user. dbPort 0
// leaves the Config default (5432). Pure for testability.
func restoreDBConfig(cfg backup.Config, dbHost string, dbPort int, superuserPassword string) backup.Config {
	if dbHost == "" {
		cfg.DirectDB = false // default docker-exec path; explicit so a reused Config can't force TCP
		cfg.SuperuserPassword = superuserPassword
		return cfg
	}
	cfg.DirectDB = true
	cfg.DBHost = dbHost
	if dbPort != 0 {
		cfg.DBPort = dbPort
	}
	cfg.DBUser = cfg.DBSuperuser
	cfg.DBPassword = superuserPassword
	return cfg
}

func runBackupList(cmd *cobra.Command, args []string) error {
	jsonOutput, _ := cmd.Flags().GetBool("json")

	// For listing backups on disk, we don't need a DB connection.
	// But we can also show job history from the DB if available.
	cfg := backup.DefaultConfig()

	logger := logging.NewLogger("warn")
	mgr := backup.NewManager(nil, logger, cfg)

	backups, err := mgr.List()
	if err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Error: %s\n", err)
		os.Exit(1)
	}

	if jsonOutput {
		if backups == nil {
			backups = []backup.BackupInfo{}
		}
		out, _ := json.MarshalIndent(backups, "", "  ")
		fmt.Fprintln(cmd.OutOrStdout(), string(out))
		return nil
	}

	if len(backups) == 0 {
		fmt.Fprintln(cmd.OutOrStdout(), "No backups found.")
		return nil
	}

	fmt.Fprintf(cmd.OutOrStdout(), "%-45s %-12s %s\n", "Name", "Size", "Created")
	fmt.Fprintln(cmd.OutOrStdout(), "─────────────────────────────────────────────────────────────────────")
	for _, b := range backups {
		fmt.Fprintf(cmd.OutOrStdout(), "%-45s %-12s %s\n",
			b.Name,
			formatBytes(b.Size),
			b.CreatedAt.Format("2006-01-02 15:04:05"),
		)
	}

	return nil
}

// formatBytes formats a byte count into a human-readable string.
func formatBytes(b int64) string {
	const (
		KB = 1024
		MB = KB * 1024
		GB = MB * 1024
	)
	switch {
	case b >= GB:
		return fmt.Sprintf("%.1f GB", float64(b)/float64(GB))
	case b >= MB:
		return fmt.Sprintf("%.1f MB", float64(b)/float64(MB))
	case b >= KB:
		return fmt.Sprintf("%.1f KB", float64(b)/float64(KB))
	default:
		return fmt.Sprintf("%d B", b)
	}
}

// copyBackupFile copies a file from src to dst (used when os.Rename fails
// across filesystem boundaries).
func copyBackupFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	// 0600: the archive holds the full mail store + DB dump. os.Create would
	// leave it world-readable (0666 & umask) on the EXDEV copy fallback so any
	// local user could read it (audit E-L2).
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer out.Close()

	// O_CREATE|0600 only sets the mode when creating; a pre-existing dst keeps
	// its old (possibly world-readable) mode, so force it (audit P2-9).
	if err := out.Chmod(0o600); err != nil {
		return err
	}

	if _, err := out.ReadFrom(in); err != nil {
		return err
	}
	return out.Close()
}

// apiContainerRunning reports whether the vectis-api container is up. A FULL
// backup (including mail) can only run inside that container.
func apiContainerRunning() bool {
	out, err := dockerInspect(apiContainerName, "{{.State.Running}}")
	return err == nil && out == "true"
}

// containerBackupArgs builds the `docker exec` argv that triggers a full backup
// inside the api container. --db-host postgres forces the TCP dump path (the
// in-container CLI has no docker socket of its own to exec into Postgres);
// --json --quiet keep stdout to pure JSON we can parse.
func containerBackupArgs() []string {
	return []string{"exec", apiContainerName, "vectis", "backup", "create", "--db-host", "postgres", "--json", "--quiet"}
}

// dockerCopyArgs builds the `docker cp` argv used to retrieve a backup archive
// from inside the api container to the host (for older installs that don't
// bind-mount /var/vectis/backups).
func dockerCopyArgs(containerPath, hostPath string) []string {
	return []string{"cp", apiContainerName + ":" + containerPath, hostPath}
}

// dockerCopyFromAPI copies a file out of the api container onto the host.
func dockerCopyFromAPI(containerPath, hostPath string) error {
	out, err := exec.Command("docker", dockerCopyArgs(containerPath, hostPath)...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// containerBackupResult mirrors the JSON emitted by `vectis backup create --json`.
type containerBackupResult struct {
	Path         string `json:"path"`
	Size         int64  `json:"size"`
	MailIncluded bool   `json:"mail_included"`
}

// delegateContainerBackup triggers a FULL backup inside the vectis-api
// container via `docker exec`. The api container has both the mail-data volume
// and the database (over the Docker network), so unlike a host-run backup it
// captures mail. The archive is written to /var/vectis/backups, which the api
// service bind-mounts from the host, so the file is visible on the host
// afterwards.
func delegateContainerBackup(ctx context.Context) (*containerBackupResult, error) {
	cmd := exec.CommandContext(ctx, "docker", containerBackupArgs()...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("in-container backup failed: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	var res containerBackupResult
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &res); err != nil {
		return nil, fmt.Errorf("parsing in-container backup output: %w (got: %q)", err, strings.TrimSpace(stdout.String()))
	}
	if res.Path == "" {
		return nil, fmt.Errorf("in-container backup returned no path (output: %q)", strings.TrimSpace(stdout.String()))
	}
	return &res, nil
}

func init() {
	backupCreateCmd.Flags().StringVar(&backupOutput, "output", "", "Output path for the backup archive")
	backupCreateCmd.Flags().StringVar(&backupDBHost, "db-host", "", "Dump the DB over TCP from this directly-reachable Postgres host (requires pg_dump on the host) instead of docker exec into the vectis-postgres container")
	backupRestoreCmd.Flags().BoolVar(&backupConfirm, "confirm", false, "Confirm destructive restore operation")
	backupRestoreCmd.Flags().BoolVar(&backupSkipMail, "skip-mail", false, "Leave the mail on the server as it is, for example if only the database is damaged")
	backupRestoreCmd.Flags().StringVar(&backupDBHost, "db-host", "", "Restore the DB over TCP to this directly-reachable Postgres host as the superuser (requires psql on the host) instead of docker exec into the vectis-postgres container")

	backupCmd.AddCommand(backupCreateCmd)
	backupCmd.AddCommand(backupRestoreCmd)
	backupCmd.AddCommand(backupListCmd)
	RootCmd.AddCommand(backupCmd)
}
