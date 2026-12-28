package backup

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/argon2"

	"github.com/Veltara-Works/vectis/internal/repository"
)

// secretsExcludeFiles lists tar exclude patterns for files that must never be
// included in backup archives. These files contain credentials and must be
// backed up separately by the operator using secure, out-of-band mechanisms.
//
// The pattern is a GLOB (`secrets.yaml*`), not just the literal name: config
// tooling leaves renamed copies in the config dir on every cutover
// (secrets.yaml.pre-v0.1.17, secrets.yaml.bak.YYYYMMDD, secrets.yaml.pre-f3.*,
// …) and each one holds the SAME live credentials. Excluding only the exact
// name `secrets.yaml` leaked those variants into the (encrypted) archive — found
// by the 2026-05-30 Scenario-B DR drill (Finding A). Patterns are passed
// verbatim to `tar --exclude` (no shell), so tar does the glob matching.
var secretsExcludeFiles = map[string]bool{
	"secrets.yaml*": true,
}

// incrementalArchivePrefix is the filename prefix given to every incremental
// backup archive (see runCreateIncremental). It is the on-disk discriminator
// used to keep incrementals out of the direct (full-only) restore path.
const incrementalArchivePrefix = "vectis-incr-"

// backupTypeMarkerFile is the in-archive marker an incremental backup writes to
// record its type ("incremental"). Full backups write no marker, so its absence
// means "full". It is the authoritative record of the archive type — used as the
// belt-and-suspenders restore guard for archives that were renamed off the
// vectis-incr- convention.
const backupTypeMarkerFile = "backup-type.txt"

// ErrIncrementalRestore is returned when a direct restore is attempted against
// an incremental archive. An incremental holds only the mail changed since its
// parent full backup; the direct restore path treats every archive as a full
// snapshot and clears the maildir before unpacking, so restoring an incremental
// on its own permanently destroys all mail older than the parent. Chain restore
// (full + subsequent incrementals) is not yet wired into the restore path, so
// the only safe operation today is restoring the base full backup.
var ErrIncrementalRestore = errors.New("cannot restore an incremental backup directly: it holds only the changes since its parent full backup, and restoring it alone would erase all older mail — restore the base full backup instead (the archive whose name has no \"-incr-\" segment)")

// IsIncrementalArchiveName reports whether the given backup path or filename
// names an incremental archive, based on the vectis-incr- naming convention.
func IsIncrementalArchiveName(name string) bool {
	return strings.HasPrefix(filepath.Base(name), incrementalArchivePrefix)
}

// Config holds the backup manager configuration.
type Config struct {
	BackupDir   string // default /var/vectis/backups
	MailDataDir string // default /var/vectis/mail
	DKIMDir     string // default /var/vectis/dkim
	ConfigDir   string // default /etc/vectis
	SnapshotDir string // default /var/vectis/snapshots

	// Database connection settings for pg_dump/psql.
	DBHost     string
	DBPort     int
	DBName     string
	DBUser     string
	DBPassword string

	// DBContainer / DBService / DBSuperuser / SuperuserPassword drive the
	// host-run restore path (runbook Scenario B). On the host the CLI cannot
	// resolve the Docker-internal "postgres" hostname, may not have psql
	// installed, and the app user (vectis_api) cannot restore superuser-owned
	// extension objects (e.g. pgcrypto). So restore loads the dump via
	// `docker exec <DBContainer> psql -U <DBSuperuser>` instead. Found by the
	// 2026-05-30 Scenario-B DR drill (Finding B).
	DBContainer       string // Postgres container name, default "vectis-postgres"
	DBService         string // Postgres docker-compose service name, default "postgres"
	DBSuperuser       string // DB superuser for restore, default "postgres"
	SuperuserPassword string // superuser password (secrets.database.superuser_password)

	// DirectDB forces the TCP pg_dump/psql path against cfg.DBHost even when the
	// Manager has a nil pool (host CLI). It is set by `vectis backup create
	// --db-host <host>` for operators whose Postgres is directly reachable from
	// the host, as an opt-in alternative to the default docker-exec-into-container
	// path (which the host CLI uses otherwise). A directly-reachable DB is assumed
	// already running, so the docker DB bring-up becomes a no-op.
	DirectDB bool

	// ValkeyPassword lets a restore on the host reach Valkey (writeServerConfig).
	ValkeyPassword string

	// Docker compose path for stopping/starting services.
	ComposePath string

	// EncryptionKey is used to encrypt backup archives with AES-256-GCM.
	// When set, backups are written as .tar.gz.enc files. When empty, backups
	// are written as plaintext .tar.gz (not recommended for production).
	// The key is derived from the API secret in secrets.yaml via SHA-256.
	EncryptionKey string

	// MaxIncrementalChain is the maximum number of incremental backups before
	// a full backup is forced. Default 7 (one full per week with daily incrementals).
	MaxIncrementalChain int
}

// DefaultConfig returns a Config with production defaults.
func DefaultConfig() Config {
	return Config{
		BackupDir:           "/var/vectis/backups",
		MailDataDir:         "/var/vectis/mail",
		DKIMDir:             "/var/vectis/dkim",
		ConfigDir:           "/etc/vectis",
		SnapshotDir:         "/var/vectis/snapshots",
		DBHost:              "postgres",
		DBPort:              5432,
		DBName:              "vectis",
		DBUser:              "vectis_api",
		DBContainer:         "vectis-postgres",
		DBService:           "postgres",
		DBSuperuser:         "postgres",
		ComposePath:         "/etc/vectis/docker-compose.yml",
		MaxIncrementalChain: 7,
	}
}

// CompletionCallback is called when an async backup/restore finishes.
// path is the archive path (empty on failure), sizeMB is the size in MB,
// durationSecs is wall-clock seconds, and err is non-nil on failure.
type CompletionCallback func(path string, sizeMB int64, durationSecs int, err error)

// Manager handles backup creation and restoration.
type Manager struct {
	db         *pgxpool.Pool
	logger     *slog.Logger
	cfg        Config
	repo       *repository.BackupRepo
	onComplete CompletionCallback

	// manifestMu serialises the manifest's load→mutate→whole-file-rewrite
	// sequence. Backups are single-writer in practice, but a UI-triggered backup
	// (recordBackup) can run concurrently with the scheduler's prune reconcile,
	// and both rewrite manifest.json wholesale — without this a just-recorded
	// backup could be dropped from the chain (silent DR loss).
	manifestMu sync.Mutex

	// Service-control hooks used by restore. They default to the docker
	// compose implementations below; the backup-restore integration test
	// overrides them with no-ops because CI has no compose stack to control.
	stopServicesFn  func(context.Context) error
	startServicesFn func(context.Context) error
	healthCheckFn   func(context.Context) error

	// writeConfigFn writes the generated configuration for the restored data. In
	// the api container, which can't control the other services, it does nothing.
	writeConfigFn func(context.Context) error

	// dumpDBFn writes the database dump; restoreDBFn loads a SQL dump back into
	// Postgres; ensureDBUpFn makes sure the DB container is running before that
	// load. Defaults drive Docker (the production host path); the backup-restore
	// integration test overrides them because CI has no compose stack / DB
	// container to drive.
	dumpDBFn     func(ctx context.Context, dumpPath string) error
	restoreDBFn  func(ctx context.Context, dumpPath string) error
	ensureDBUpFn func(context.Context) error
}

// NewManager creates a new backup Manager.
func NewManager(db *pgxpool.Pool, logger *slog.Logger, cfg Config) *Manager {
	m := &Manager{
		db:     db,
		logger: logger,
		cfg:    cfg,
	}
	// A nil pool is valid: the host-run `vectis backup restore` cannot reach the
	// Docker-internal DB, so it runs without DB-backed job tracking. Guard repo
	// access via the job* helpers below.
	if db != nil {
		m.repo = repository.NewBackupRepo(db)
	}
	m.stopServicesFn = m.stopServices
	m.startServicesFn = m.startServices
	m.healthCheckFn = m.healthCheck
	m.writeConfigFn = m.writeServerConfig
	if db != nil {
		m.writeConfigFn = func(context.Context) error { return nil }
	}
	if db != nil || cfg.DirectDB {
		// Reachable-DB path: either a real pool (in-app/api container, reachable
		// over the Docker network as cfg.DBUser) or an operator-supplied --db-host
		// (cfg.DirectDB) for a host that can reach Postgres directly. Use the TCP
		// pg_dump/psql path and skip the docker DB bring-up (the DB is assumed
		// already running). Only the default host CLI path (nil pool, no --db-host)
		// needs the docker-exec path + ensureDBUp.
		m.dumpDBFn = m.dumpDatabase
		m.restoreDBFn = m.restoreDatabase
		m.ensureDBUpFn = func(context.Context) error { return nil }
	} else {
		m.dumpDBFn = m.dumpDatabaseViaDocker
		m.restoreDBFn = m.restoreDatabaseViaDocker
		m.ensureDBUpFn = m.ensureDBUp
	}
	return m
}

// --- nil-safe job tracking ---------------------------------------------------
// These wrap the backup_jobs repo so the restore path works with a nil pool
// (host CLI restore: the DB is unreachable from the host until it is itself
// restored). When repo is nil, job tracking is skipped.

func (m *Manager) jobCreate(ctx context.Context, action string, triggeredBy *string) (string, error) {
	if m.repo == nil {
		return "no-db-" + action, nil
	}
	job, err := m.repo.Create(ctx, action, triggeredBy)
	if err != nil {
		return "", err
	}
	return job.ID, nil
}

func (m *Manager) jobProgress(ctx context.Context, jobID string, progress int, step string) {
	if m.repo == nil {
		return
	}
	_ = m.repo.UpdateProgress(ctx, jobID, progress, step)
}

func (m *Manager) jobFail(ctx context.Context, jobID, errMsg string) {
	if m.repo == nil {
		return
	}
	_ = m.repo.Fail(ctx, jobID, errMsg)
}

func (m *Manager) jobComplete(ctx context.Context, jobID, path string) error {
	if m.repo == nil {
		return nil
	}
	return m.repo.Complete(ctx, jobID, path)
}

// SetOnComplete registers a callback invoked when async operations finish.
func (m *Manager) SetOnComplete(cb CompletionCallback) {
	m.onComplete = cb
}

// BackupInfo describes a backup archive on disk.
type BackupInfo struct {
	Path      string    `json:"path"`
	Name      string    `json:"name"`
	Size      int64     `json:"size"`
	CreatedAt time.Time `json:"created_at"`
}

// Create creates a full backup. It dumps the database, archives mail data,
// config files, and DKIM keys into a single tar.gz archive. Progress is tracked
// in the backup_jobs table. The backup runs synchronously; callers should invoke
// it in a goroutine for async operation.
func (m *Manager) Create(ctx context.Context, triggeredBy *string) (string, int64, error) {
	// Create job record. jobCreate is nil-pool-safe: the host CLI `vectis backup
	// create` runs without a DB pool (the host cannot resolve the Docker-internal
	// postgres hostname), so it skips DB job tracking — the same model the restore
	// path uses (Finding B follow-up, 2026-05-30 Scenario-B DR drill).
	jobID, err := m.jobCreate(ctx, "create", triggeredBy)
	if err != nil {
		return "", 0, fmt.Errorf("create backup job: %w", err)
	}

	path, size, err := m.runCreate(ctx, jobID)
	if err != nil {
		m.jobFail(ctx, jobID, err.Error())
		return "", 0, err
	}

	if err := m.jobComplete(ctx, jobID, path); err != nil {
		m.logger.Error("failed to mark backup job complete", "error", err)
	}

	// Manifest recording happens inside runCreate (the shared choke point for all
	// create paths), so no per-caller manifest write is needed here.
	return path, size, nil
}

// CreateAsync creates a backup asynchronously and returns the job ID immediately.
func (m *Manager) CreateAsync(ctx context.Context, triggeredBy *string) (string, error) {
	job, err := m.repo.Create(ctx, "create", triggeredBy)
	if err != nil {
		return "", fmt.Errorf("create backup job: %w", err)
	}

	go func() {
		start := time.Now()
		bgCtx := context.Background()
		path, size, err := m.runCreate(bgCtx, job.ID)
		duration := int(time.Since(start).Seconds())
		if err != nil {
			m.logger.Error("async backup failed", "job_id", job.ID, "error", err)
			_ = m.repo.Fail(bgCtx, job.ID, err.Error())
			if m.onComplete != nil {
				m.onComplete("", 0, duration, err)
			}
			return
		}
		if err := m.repo.Complete(bgCtx, job.ID, path); err != nil {
			m.logger.Error("failed to mark async backup complete", "job_id", job.ID, "error", err)
		}
		if m.onComplete != nil {
			m.onComplete(path, size/(1024*1024), duration, nil)
		}
	}()

	return job.ID, nil
}

// CreateIncrementalAsync creates an incremental backup (or auto-promotes to full
// if no prior full exists or the chain exceeds MaxIncrementalChain). Returns the
// job ID and the effective backup type.
func (m *Manager) CreateIncrementalAsync(ctx context.Context, triggeredBy *string) (string, BackupType, error) {
	manifest, err := LoadManifest(m.cfg.BackupDir)
	if err != nil {
		m.logger.Warn("failed to load manifest, falling back to full backup", "error", err)
	}

	// Decide: full or incremental.
	backupType := BackupIncremental
	lastFull := manifest.LastFull()
	if lastFull == nil || manifest.ChainDepth() >= m.cfg.MaxIncrementalChain {
		backupType = BackupFull
		if lastFull == nil {
			m.logger.Info("no prior full backup found, performing full backup")
		} else {
			m.logger.Info("incremental chain depth exceeded, performing full backup",
				"chain_depth", manifest.ChainDepth(),
				"max", m.cfg.MaxIncrementalChain)
		}
	}

	actionLabel := "create"
	if backupType == BackupIncremental {
		actionLabel = "create_incremental"
	}

	job, err := m.repo.Create(ctx, actionLabel, triggeredBy)
	if err != nil {
		return "", backupType, fmt.Errorf("create backup job: %w", err)
	}

	go func() {
		start := time.Now()
		bgCtx := context.Background()

		var path string
		var size int64
		var runErr error

		if backupType == BackupIncremental {
			path, size, runErr = m.runCreateIncremental(bgCtx, job.ID, lastFull)
		} else {
			path, size, runErr = m.runCreate(bgCtx, job.ID)
		}

		duration := int(time.Since(start).Seconds())
		if runErr != nil {
			m.logger.Error("async backup failed", "job_id", job.ID, "type", backupType, "error", runErr)
			_ = m.repo.Fail(bgCtx, job.ID, runErr.Error())
			if m.onComplete != nil {
				m.onComplete("", 0, duration, runErr)
			}
			return
		}

		if err := m.repo.Complete(bgCtx, job.ID, path); err != nil {
			m.logger.Error("failed to mark backup complete", "job_id", job.ID, "error", err)
		}

		// Manifest recording happens inside the create workers (runCreate /
		// runCreateIncremental), the shared choke point for all create paths.
		if m.onComplete != nil {
			m.onComplete(path, size/(1024*1024), duration, nil)
		}
	}()

	return job.ID, backupType, nil
}

// recordBackup appends a just-created archive to the backup manifest so it
// participates in chain detection, restore, chain-depth accounting, and
// manifest-aware prune. It is called from the internal create workers (runCreate,
// runCreateIncremental) — the single choke point every create path funnels
// through — so ALL paths record consistently. Previously CreateAsync (the UI
// full-backup path) wrote no manifest entry, making UI fulls invisible to the
// restore chain (silent DR data loss). Failures are logged at ERROR but never
// fail the backup: the archive is already on disk and valid, and failing the job
// would not un-write it — but an unrecorded backup is a real problem worth loud
// logging. parent is nil for full backups; for incrementals it is the base full.
func (m *Manager) recordBackup(jobID, path string, size int64, typ BackupType, parent *ManifestEntry) {
	m.manifestMu.Lock()
	defer m.manifestMu.Unlock()

	manifest, err := LoadManifest(m.cfg.BackupDir)
	if err != nil {
		m.logger.Error("backup: load manifest to record backup", "path", path, "error", err)
		return
	}
	// The manifest ID must be UNIQUE per backup — it keys the full→incremental
	// chain in LastFull/IncrementalsSince/RestoreChain/Prune. On the host CLI path
	// there is no DB job row, so jobID is the non-unique sentinel "no-db-create";
	// fall back to the archive's timestamped basename, which is as unique as the
	// archives themselves (Copilot review, PR #3).
	id := jobID
	if m.repo == nil {
		id = filepath.Base(path)
	}
	entry := ManifestEntry{
		ID:        id,
		Type:      typ,
		Path:      path,
		Size:      size,
		CreatedAt: time.Now().UTC(),
	}
	if parent != nil {
		entry.ParentID = parent.ID
	}
	if err := manifest.Add(entry); err != nil {
		m.logger.Error("backup: record backup in manifest", "path", path, "id", id, "error", err)
	}
}

// reconcileManifest drops manifest entries whose archive no longer exists on
// disk (and any now-orphaned incrementals). It loads a FRESH manifest under the
// lock so it can't clobber an entry a concurrent recordBackup just added — the
// caller (prune) may have loaded its own stale copy earlier for the protected
// set, which must never be the copy that gets written back.
func (m *Manager) reconcileManifest() {
	m.manifestMu.Lock()
	defer m.manifestMu.Unlock()

	manifest, err := LoadManifest(m.cfg.BackupDir)
	if err != nil {
		m.logger.Error("backup: load manifest to reconcile", "error", err)
		return
	}
	if n := manifest.Prune(); n > 0 {
		if err := manifest.Save(); err != nil {
			m.logger.Error("backup: save reconciled manifest", "error", err)
		}
	}
}

// tempDirPrefixes are the os.MkdirTemp prefixes the create/restore workers use
// in os.TempDir(). A SIGKILL (OOM, container kill) skips their deferred
// os.RemoveAll, orphaning the working tree — which for a full backup holds the
// whole mail-data.tar (tens of GB) — in /tmp until the host-root disk fills.
// "vectis-backup-" also covers "vectis-backup-incr-"; "vectis-restore-" also
// covers "vectis-restore-keep-". The restore staging dir (.vectis-restore-stage-)
// is deliberately NOT here: it lives inside the restore target dir, never /tmp.
var tempDirPrefixes = []string{"vectis-backup-", "vectis-incr-apply-", "vectis-restore-"}

// SweepOrphanTemp reclaims backup/restore temp working dirs (in os.TempDir()) and
// *.tmp sidecars (in BackupDir — the VXB2 encrypt tmp and manifest tmp) left
// behind when a backup/restore process was SIGKILLed before its defers could run.
// It is safe ONLY at startup, before any backup/restore goroutine can exist: at
// that point every matching entry is definitionally an orphan from a previous
// process, so no age guard is needed. Returns the number of entries removed.
func (m *Manager) SweepOrphanTemp() int {
	removed := 0

	// 1. Orphaned working directories in os.TempDir().
	tmp := os.TempDir()
	if entries, err := os.ReadDir(tmp); err == nil {
		for _, e := range entries {
			if !e.IsDir() {
				continue // we only ever create dirs here; leave stray files alone
			}
			name := e.Name()
			matched := false
			for _, p := range tempDirPrefixes {
				if strings.HasPrefix(name, p) {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
			full := filepath.Join(tmp, name)
			if err := os.RemoveAll(full); err != nil {
				m.logger.Warn("temp-sweep: remove orphan dir", "path", full, "error", err)
				continue
			}
			m.logger.Info("temp-sweep: removed orphaned backup temp dir", "path", full)
			removed++
		}
	} else {
		m.logger.Warn("temp-sweep: read temp dir", "path", tmp, "error", err)
	}

	// 2. Orphaned *.tmp sidecars in the backup dir (interrupted atomic writes:
	// vectis-*.tar.gz[.enc].tmp from encryptFile, manifest.json.tmp from Save).
	if entries, err := os.ReadDir(m.cfg.BackupDir); err == nil {
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".tmp") {
				continue
			}
			full := filepath.Join(m.cfg.BackupDir, e.Name())
			if err := os.Remove(full); err != nil {
				m.logger.Warn("temp-sweep: remove orphan tmp file", "path", full, "error", err)
				continue
			}
			m.logger.Info("temp-sweep: removed orphaned tmp sidecar", "path", full)
			removed++
		}
	}

	return removed
}

func (m *Manager) runCreate(ctx context.Context, jobID string) (string, int64, error) {
	// Ensure backup directory exists.
	if err := os.MkdirAll(m.cfg.BackupDir, 0700); err != nil {
		return "", 0, fmt.Errorf("create backup directory: %w", err)
	}

	timestamp := time.Now().UTC().Format("20060102-150405")
	encrypted := m.cfg.EncryptionKey != ""
	ext := ".tar.gz"
	if encrypted {
		ext = ".tar.gz.enc"
	}
	archiveName := fmt.Sprintf("vectis-%s%s", timestamp, ext)
	archivePath := filepath.Join(m.cfg.BackupDir, archiveName)

	// Create a temp working directory for assembling the backup contents.
	tmpDir, err := os.MkdirTemp("", "vectis-backup-*")
	if err != nil {
		return "", 0, fmt.Errorf("create temp dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	// Step 1: Database dump (0% -> 25%)
	m.jobProgress(ctx, jobID, 5, "Dumping database")
	m.logger.Info("backup: dumping database", "job_id", jobID)

	dbDumpPath := filepath.Join(tmpDir, "database.sql")
	if err := m.dumpDBFn(ctx, dbDumpPath); err != nil {
		return "", 0, fmt.Errorf("database dump: %w", err)
	}
	m.jobProgress(ctx, jobID, 25, "Database dump complete")

	// Step 2: Archive mail data (25% -> 60%)
	m.jobProgress(ctx, jobID, 30, "Archiving mail data")
	m.logger.Info("backup: archiving mail data", "job_id", jobID)

	mailArchive := filepath.Join(tmpDir, "mail-data.tar")
	if err := m.archiveDirectory(ctx, m.cfg.MailDataDir, mailArchive); err != nil {
		// Mail data dir might not exist yet (fresh install), treat as non-fatal.
		if !os.IsNotExist(err) {
			return "", 0, fmt.Errorf("archive mail data: %w", err)
		}
		m.logger.Warn("backup: mail data directory not found, skipping", "path", m.cfg.MailDataDir)
	}
	m.jobProgress(ctx, jobID, 60, "Mail data archived")

	// Step 3: Copy config files (60% -> 80%)
	// SECURITY: secrets.yaml is excluded from backups. It contains DB passwords,
	// API secrets, and orchestrator tokens. Operators must back up secrets
	// separately using secure, out-of-band mechanisms.
	m.jobProgress(ctx, jobID, 65, "Copying configuration (excluding secrets)")
	m.logger.Info("backup: copying config files (excluding secrets)", "job_id", jobID)

	configArchive := filepath.Join(tmpDir, "config.tar")
	if err := m.archiveDirectoryExcluding(ctx, m.cfg.ConfigDir, configArchive, secretsExcludeFiles); err != nil {
		if !os.IsNotExist(err) {
			return "", 0, fmt.Errorf("archive config: %w", err)
		}
		m.logger.Warn("backup: config directory not found, skipping", "path", m.cfg.ConfigDir)
	}
	m.jobProgress(ctx, jobID, 80, "Configuration copied")

	// Step 4: Copy DKIM keys (80% -> 90%)
	m.jobProgress(ctx, jobID, 85, "Copying DKIM keys")
	m.logger.Info("backup: copying DKIM keys", "job_id", jobID)

	dkimArchive := filepath.Join(tmpDir, "dkim.tar")
	if err := m.archiveDirectory(ctx, m.cfg.DKIMDir, dkimArchive); err != nil {
		if !os.IsNotExist(err) {
			return "", 0, fmt.Errorf("archive DKIM keys: %w", err)
		}
		m.logger.Warn("backup: DKIM directory not found, skipping", "path", m.cfg.DKIMDir)
	}
	m.jobProgress(ctx, jobID, 90, "DKIM keys copied")

	// Step 5: Create final tar.gz archive (90% -> 100%)
	m.jobProgress(ctx, jobID, 92, "Creating backup archive")
	m.logger.Info("backup: creating final archive", "job_id", jobID, "path", archivePath)

	if encrypted {
		// Create plaintext archive in temp dir, then encrypt to final path.
		plaintextPath := filepath.Join(tmpDir, "backup.tar.gz")
		if err := m.createFinalArchive(ctx, tmpDir, plaintextPath); err != nil {
			os.Remove(archivePath)
			return "", 0, fmt.Errorf("create archive: %w", err)
		}

		m.jobProgress(ctx, jobID, 96, "Encrypting backup archive")
		m.logger.Info("backup: encrypting archive", "job_id", jobID)

		if err := encryptFile(plaintextPath, archivePath, m.cfg.EncryptionKey); err != nil {
			os.Remove(archivePath)
			return "", 0, fmt.Errorf("encrypt archive: %w", err)
		}
		os.Remove(plaintextPath)
	} else {
		m.logger.Warn("backup: encryption not configured — backup is plaintext. Set encryption key in secrets.yaml for production use.")
		if err := m.createFinalArchive(ctx, tmpDir, archivePath); err != nil {
			os.Remove(archivePath)
			return "", 0, fmt.Errorf("create archive: %w", err)
		}
	}

	// Verify the archive.
	info, err := os.Stat(archivePath)
	if err != nil {
		return "", 0, fmt.Errorf("stat archive: %w", err)
	}
	if info.Size() == 0 {
		os.Remove(archivePath)
		return "", 0, fmt.Errorf("backup archive is empty")
	}

	m.logger.Info("backup complete",
		"job_id", jobID,
		"path", archivePath,
		"size_bytes", info.Size(),
	)

	m.recordBackup(jobID, archivePath, info.Size(), BackupFull, nil)
	return archivePath, info.Size(), nil
}

// runCreateIncremental creates a backup containing only the database (always full)
// and mail files modified since the parent full backup. Config and DKIM are always
// included in full since they're tiny.
func (m *Manager) runCreateIncremental(ctx context.Context, jobID string, parent *ManifestEntry) (string, int64, error) {
	if err := os.MkdirAll(m.cfg.BackupDir, 0700); err != nil {
		return "", 0, fmt.Errorf("create backup directory: %w", err)
	}

	timestamp := time.Now().UTC().Format("20060102-150405")
	encrypted := m.cfg.EncryptionKey != ""
	ext := ".tar.gz"
	if encrypted {
		ext = ".tar.gz.enc"
	}
	archiveName := fmt.Sprintf("%s%s%s", incrementalArchivePrefix, timestamp, ext)
	archivePath := filepath.Join(m.cfg.BackupDir, archiveName)

	tmpDir, err := os.MkdirTemp("", "vectis-backup-incr-*")
	if err != nil {
		return "", 0, fmt.Errorf("create temp dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	// Step 1: Database dump (always full — small relative to mail).
	m.jobProgress(ctx, jobID, 5, "Dumping database")
	m.logger.Info("incremental backup: dumping database", "job_id", jobID)

	dbDumpPath := filepath.Join(tmpDir, "database.sql")
	if err := m.dumpDBFn(ctx, dbDumpPath); err != nil {
		return "", 0, fmt.Errorf("database dump: %w", err)
	}
	m.jobProgress(ctx, jobID, 25, "Database dump complete")

	// Step 2: Archive only mail files modified since the parent backup.
	m.jobProgress(ctx, jobID, 30, "Archiving changed mail data")
	m.logger.Info("incremental backup: archiving mail changes since parent",
		"job_id", jobID,
		"since", parent.CreatedAt.Format(time.RFC3339))

	mailArchive := filepath.Join(tmpDir, "mail-data.tar")
	if err := m.archiveDirectoryNewer(ctx, m.cfg.MailDataDir, mailArchive, parent.CreatedAt); err != nil {
		if !os.IsNotExist(err) {
			return "", 0, fmt.Errorf("archive incremental mail data: %w", err)
		}
		m.logger.Warn("incremental backup: mail data directory not found, skipping", "path", m.cfg.MailDataDir)
	}
	m.jobProgress(ctx, jobID, 60, "Mail changes archived")

	// Step 3: Config (always full, tiny).
	m.jobProgress(ctx, jobID, 65, "Copying configuration (excluding secrets)")
	configArchive := filepath.Join(tmpDir, "config.tar")
	if err := m.archiveDirectoryExcluding(ctx, m.cfg.ConfigDir, configArchive, secretsExcludeFiles); err != nil {
		if !os.IsNotExist(err) {
			return "", 0, fmt.Errorf("archive config: %w", err)
		}
	}
	m.jobProgress(ctx, jobID, 80, "Configuration copied")

	// Step 4: DKIM (always full, tiny).
	m.jobProgress(ctx, jobID, 85, "Copying DKIM keys")
	dkimArchive := filepath.Join(tmpDir, "dkim.tar")
	if err := m.archiveDirectory(ctx, m.cfg.DKIMDir, dkimArchive); err != nil {
		if !os.IsNotExist(err) {
			return "", 0, fmt.Errorf("archive DKIM keys: %w", err)
		}
	}
	m.jobProgress(ctx, jobID, 90, "DKIM keys copied")

	// Step 5: Write a type marker so restore knows this is incremental. Fail the
	// backup if it can't be written: the marker is the authoritative signal the
	// restore guard reads to refuse an incremental that was renamed off the
	// vectis-incr- convention, so a silently-absent marker would erode that guard.
	typeMarker := filepath.Join(tmpDir, backupTypeMarkerFile)
	if err := os.WriteFile(typeMarker, []byte(string(BackupIncremental)+"\n"), 0600); err != nil {
		return "", 0, fmt.Errorf("write backup type marker: %w", err)
	}

	// Step 6: Create final archive.
	m.jobProgress(ctx, jobID, 92, "Creating backup archive")
	m.logger.Info("incremental backup: creating final archive", "job_id", jobID, "path", archivePath)

	if encrypted {
		plaintextPath := filepath.Join(tmpDir, "backup.tar.gz")
		if err := m.createFinalArchive(ctx, tmpDir, plaintextPath); err != nil {
			os.Remove(archivePath)
			return "", 0, fmt.Errorf("create archive: %w", err)
		}
		m.jobProgress(ctx, jobID, 96, "Encrypting backup archive")
		if err := encryptFile(plaintextPath, archivePath, m.cfg.EncryptionKey); err != nil {
			os.Remove(archivePath)
			return "", 0, fmt.Errorf("encrypt archive: %w", err)
		}
		os.Remove(plaintextPath)
	} else {
		if err := m.createFinalArchive(ctx, tmpDir, archivePath); err != nil {
			os.Remove(archivePath)
			return "", 0, fmt.Errorf("create archive: %w", err)
		}
	}

	info, err := os.Stat(archivePath)
	if err != nil {
		return "", 0, fmt.Errorf("stat archive: %w", err)
	}

	m.logger.Info("incremental backup complete",
		"job_id", jobID,
		"path", archivePath,
		"size_bytes", info.Size(),
	)

	m.recordBackup(jobID, archivePath, info.Size(), BackupIncremental, parent)
	return archivePath, info.Size(), nil
}

// archiveDirectoryNewer creates a tar of files modified since the given time.
func (m *Manager) archiveDirectoryNewer(ctx context.Context, srcDir, dstPath string, since time.Time) error {
	if _, err := os.Stat(srcDir); err != nil {
		return err
	}

	sinceStr := since.Format("2006-01-02 15:04:05")
	cmd := exec.CommandContext(ctx, "tar",
		"-cf", dstPath,
		"--newer="+sinceStr,
		"-C", filepath.Dir(srcDir),
		filepath.Base(srcDir),
	)

	output, err := cmd.CombinedOutput()
	if err != nil {
		// tar exits 1 when "file changed as we read it" or "no files matched"
		// — check if the archive was still created.
		if _, statErr := os.Stat(dstPath); statErr == nil {
			m.logger.Debug("tar --newer exited non-zero but archive was created",
				"exit_error", err.Error(),
				"output", string(output))
			return nil
		}
		return fmt.Errorf("tar --newer failed for %s: %w: %s", srcDir, err, string(output))
	}

	return nil
}

// RestoreChain restores from the latest full backup plus all subsequent
// incrementals. It reads the manifest to determine the chain.
func (m *Manager) RestoreChain(ctx context.Context, triggeredBy *string) error {
	manifest, err := LoadManifest(m.cfg.BackupDir)
	if err != nil {
		return fmt.Errorf("load manifest: %w", err)
	}

	chain := manifest.RestoreChain()
	if len(chain) == 0 {
		return fmt.Errorf("no backup chain found — manifest has no full backup")
	}

	// Verify all archives exist.
	for _, entry := range chain {
		if _, err := os.Stat(entry.Path); err != nil {
			return fmt.Errorf("backup archive missing from chain: %s (%s)", entry.Path, entry.ID)
		}
	}

	m.logger.Info("restoring from backup chain",
		"full_id", chain[0].ID,
		"chain_length", len(chain))

	// Restore the full backup first.
	if err := m.Restore(ctx, chain[0].Path, triggeredBy); err != nil {
		return fmt.Errorf("restore full backup: %w", err)
	}

	// Apply each incremental on top (mail data overlay, database re-dumped).
	for i, entry := range chain[1:] {
		m.logger.Info("applying incremental backup",
			"step", i+1,
			"id", entry.ID,
			"path", entry.Path)

		if err := m.applyIncremental(ctx, entry.Path); err != nil {
			return fmt.Errorf("apply incremental %s: %w", entry.ID, err)
		}
	}

	return nil
}

// applyIncremental extracts an incremental backup on top of existing data.
// It restores the database dump (overwriting the full one) and overlays
// the mail data tar (newer files overwrite older ones).
func (m *Manager) applyIncremental(ctx context.Context, archivePath string) error {
	tmpDir, err := os.MkdirTemp("", "vectis-incr-apply-*")
	if err != nil {
		return fmt.Errorf("create temp dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	extractPath := archivePath
	if strings.HasSuffix(archivePath, ".enc") {
		if m.cfg.EncryptionKey == "" {
			return fmt.Errorf("incremental is encrypted but no key configured")
		}
		decryptedPath := filepath.Join(tmpDir, "backup.tar.gz")
		if err := decryptFile(archivePath, decryptedPath, m.cfg.EncryptionKey); err != nil {
			return fmt.Errorf("decrypt incremental: %w", err)
		}
		extractPath = decryptedPath
	}

	cmd := exec.CommandContext(ctx, "tar", "-xzf", extractPath, "-C", tmpDir)
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("extract incremental: %w: %s", err, string(output))
	}

	// Restore database (overwrites the one from full backup). Uses the same
	// injectable hook as the full restore so the host path goes via docker exec.
	dbDump := filepath.Join(tmpDir, "database.sql")
	if _, err := os.Stat(dbDump); err == nil {
		if err := m.restoreDBFn(ctx, dbDump); err != nil {
			return fmt.Errorf("restore incremental database: %w", err)
		}
	}

	// Overlay mail data (extract on top of existing).
	mailArchive := filepath.Join(tmpDir, "mail-data.tar")
	if _, err := os.Stat(mailArchive); err == nil {
		cmd := exec.CommandContext(ctx, "tar",
			"-xf", mailArchive,
			"-C", filepath.Dir(m.cfg.MailDataDir),
		)
		if output, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("overlay incremental mail data: %w: %s", err, string(output))
		}
	}

	return nil
}

// Restore restores from a backup archive. This is a destructive operation:
// it stops services, restores database, mail data, config, and DKIM keys,
// then restarts services and runs a health check.
func (m *Manager) Restore(ctx context.Context, backupPath string, triggeredBy *string) error {
	// Reject an incremental archive up front (BAK-1): the restore path below
	// treats every archive as a full snapshot and clears the maildir before
	// unpacking, so restoring an incremental alone destroys all older mail.
	if IsIncrementalArchiveName(backupPath) {
		return ErrIncrementalRestore
	}

	// No separate validate pre-flight: runRestore decrypts/extracts the archive
	// as its first step (before any service is stopped or data is dropped), so a
	// corrupt or tampered archive already fails there — validating here would
	// decrypt the whole (multi-GB) archive a second time.
	jobID, err := m.jobCreate(ctx, "restore", triggeredBy)
	if err != nil {
		return fmt.Errorf("create restore job: %w", err)
	}

	if err := m.runRestore(ctx, jobID, backupPath); err != nil {
		m.jobFail(ctx, jobID, err.Error())
		return err
	}

	if err := m.jobComplete(ctx, jobID, backupPath); err != nil {
		m.logger.Error("failed to mark restore job complete", "error", err)
	}

	return nil
}

// RestoreAsync triggers a restore asynchronously and returns the job ID.
func (m *Manager) RestoreAsync(ctx context.Context, backupPath string, triggeredBy *string) (string, error) {
	// Reject an incremental archive up front (BAK-1) — see Restore. Doing it here,
	// before the job is created and the goroutine is launched, gives the caller an
	// immediate, clear error instead of an async job that fails mid-restore.
	if IsIncrementalArchiveName(backupPath) {
		return "", ErrIncrementalRestore
	}

	// No synchronous validate pre-flight: it would fully decrypt a multi-GB .enc
	// archive before returning the 202 (blocking the request past its timeout,
	// which validateArchive couldn't honour anyway). runRestore decrypts as its
	// first step, before any destructive action, so a bad archive still fails the
	// job cleanly — surfaced via job status, not a hung request.
	jobID, err := m.jobCreate(ctx, "restore", triggeredBy)
	if err != nil {
		return "", fmt.Errorf("create restore job: %w", err)
	}

	go func() {
		bgCtx := context.Background()
		if err := m.runRestore(bgCtx, jobID, backupPath); err != nil {
			m.logger.Error("async restore failed", "job_id", jobID, "error", err)
			m.jobFail(bgCtx, jobID, err.Error())
			return
		}
		if err := m.jobComplete(bgCtx, jobID, backupPath); err != nil {
			m.logger.Error("failed to mark async restore complete", "job_id", jobID, "error", err)
		}
	}()

	return jobID, nil
}

func (m *Manager) runRestore(ctx context.Context, jobID, backupPath string) error {
	// Extract archive to temp dir.
	tmpDir, err := os.MkdirTemp("", "vectis-restore-*")
	if err != nil {
		return fmt.Errorf("create temp dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	// Step 1: Extract backup archive (0% -> 15%)
	m.jobProgress(ctx, jobID, 5, "Extracting backup archive")
	m.logger.Info("restore: extracting archive", "job_id", jobID, "path", backupPath)

	extractPath := backupPath
	if strings.HasSuffix(backupPath, ".enc") {
		// Decrypt first.
		if m.cfg.EncryptionKey == "" {
			return fmt.Errorf("backup is encrypted but no encryption key is configured")
		}
		m.jobProgress(ctx, jobID, 3, "Decrypting backup archive")
		m.logger.Info("restore: decrypting archive", "job_id", jobID)

		decryptedPath := filepath.Join(tmpDir, "backup.tar.gz")
		if err := decryptFile(backupPath, decryptedPath, m.cfg.EncryptionKey); err != nil {
			return fmt.Errorf("decrypt archive: %w", err)
		}
		extractPath = decryptedPath
	}

	cmd := exec.CommandContext(ctx, "tar", "-xzf", extractPath, "-C", tmpDir)
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("extract archive: %w: %s", err, string(output))
	}
	m.jobProgress(ctx, jobID, 15, "Archive extracted")

	// Guard (BAK-1): reject an incremental archive that slipped past the filename
	// check in Restore/RestoreAsync (e.g. a manually renamed file). The in-archive
	// marker is the authoritative record of the backup type; a full backup writes
	// no marker. This runs after extraction but before any service is stopped or
	// data is cleared, so a mislabelled incremental is caught non-destructively.
	//
	// Fail CLOSED: a missing marker (os.IsNotExist) is the expected full-backup
	// case and proceeds, but any other read error (permission, corruption) must
	// abort — silently skipping the guard on an unreadable marker could still wipe
	// mail. The archive was just extracted into our own 0700 tmpDir, so a non-
	// NotExist error here is abnormal and treated as fatal.
	markerBytes, markerErr := os.ReadFile(filepath.Join(tmpDir, backupTypeMarkerFile))
	switch {
	case markerErr == nil:
		if strings.TrimSpace(string(markerBytes)) == string(BackupIncremental) {
			m.logger.Warn("restore: refusing incremental archive (type marker)", "job_id", jobID, "path", backupPath)
			return ErrIncrementalRestore
		}
	case !os.IsNotExist(markerErr):
		return fmt.Errorf("read backup type marker: %w", markerErr)
	}

	// Step 2: Stop services (15% -> 25%)
	m.jobProgress(ctx, jobID, 18, "Stopping services")
	m.logger.Info("restore: stopping services", "job_id", jobID)

	if err := m.stopServicesFn(ctx); err != nil {
		m.logger.Warn("restore: failed to stop services (may not be running)", "error", err)
	}
	m.jobProgress(ctx, jobID, 25, "Services stopped")

	// Step 3: Restore database (25% -> 50%)
	dbDump := filepath.Join(tmpDir, "database.sql")
	if _, err := os.Stat(dbDump); err == nil {
		// The stop above took everything down, but the DB load targets a LIVE
		// Postgres (the host path drives it via `docker exec`, which needs a
		// running container). Bring the DB back up before loading.
		if err := m.ensureDBUpFn(ctx); err != nil {
			return fmt.Errorf("ensure database up before restore: %w", err)
		}
		m.jobProgress(ctx, jobID, 30, "Restoring database")
		m.logger.Info("restore: restoring database", "job_id", jobID)

		if err := m.restoreDBFn(ctx, dbDump); err != nil {
			return fmt.Errorf("restore database: %w", err)
		}
	} else {
		m.logger.Warn("restore: no database dump found in archive", "job_id", jobID)
	}
	m.jobProgress(ctx, jobID, 50, "Database restored")

	// Step 4: Restore mail data (50% -> 70%)
	mailArchive := filepath.Join(tmpDir, "mail-data.tar")
	if _, err := os.Stat(mailArchive); err == nil {
		m.jobProgress(ctx, jobID, 55, "Restoring mail data")
		m.logger.Info("restore: restoring mail data", "job_id", jobID)

		if err := m.restoreDirectory(ctx, mailArchive, m.cfg.MailDataDir); err != nil {
			return fmt.Errorf("restore mail data: %w", err)
		}
	} else {
		m.logger.Warn("restore: no mail data archive found", "job_id", jobID)
	}
	m.jobProgress(ctx, jobID, 70, "Mail data restored")

	// Step 5: Restore config files (70% -> 80%)
	configArchive := filepath.Join(tmpDir, "config.tar")
	if _, err := os.Stat(configArchive); err == nil {
		m.jobProgress(ctx, jobID, 75, "Restoring configuration")
		m.logger.Info("restore: restoring config", "job_id", jobID)

		// Preserve secrets.yaml*: it is never in a backup (excluded for
		// security) and must survive the config-dir replace (Finding E).
		if err := m.restoreDirectory(ctx, configArchive, m.cfg.ConfigDir, "secrets.yaml*"); err != nil {
			return fmt.Errorf("restore config: %w", err)
		}
	} else {
		m.logger.Warn("restore: no config archive found", "job_id", jobID)
	}
	m.jobProgress(ctx, jobID, 80, "Configuration restored")

	// Step 6: Restore DKIM keys (80% -> 85%)
	dkimArchive := filepath.Join(tmpDir, "dkim.tar")
	if _, err := os.Stat(dkimArchive); err == nil {
		m.jobProgress(ctx, jobID, 82, "Restoring DKIM keys")
		m.logger.Info("restore: restoring DKIM keys", "job_id", jobID)

		if err := m.restoreDirectory(ctx, dkimArchive, m.cfg.DKIMDir); err != nil {
			return fmt.Errorf("restore DKIM keys: %w", err)
		}
	} else {
		m.logger.Warn("restore: no DKIM archive found", "job_id", jobID)
	}
	m.jobProgress(ctx, jobID, 85, "DKIM keys restored")

	// Step 7: Write the configuration, then start services (85% -> 95%). The data
	// is restored by now, so the services start even if the first part fails.
	m.jobProgress(ctx, jobID, 86, "Writing the server's configuration")
	m.logger.Info("restore: writing the server's configuration", "job_id", jobID)
	configErr := m.writeConfigFn(ctx)

	m.jobProgress(ctx, jobID, 88, "Starting services")
	m.logger.Info("restore: starting services", "job_id", jobID)

	if err := m.startServicesFn(ctx); err != nil {
		return fmt.Errorf("start services: %w", err)
	}
	m.jobProgress(ctx, jobID, 95, "Services started")

	// Step 8: Health check (95% -> 100%)
	m.jobProgress(ctx, jobID, 96, "Running health checks")
	m.logger.Info("restore: running health checks", "job_id", jobID)

	if err := m.healthCheckFn(ctx); err != nil {
		m.logger.Warn("restore: health check reported issues", "error", err)
		// Non-fatal: services may still be starting up.
	}

	if configErr != nil {
		return fmt.Errorf("%w: %w", ErrConfigNotWritten, configErr)
	}
	m.logger.Info("restore complete", "job_id", jobID, "backup_path", backupPath)
	return nil
}

// List returns available backup archives on disk with metadata.
func (m *Manager) List() ([]BackupInfo, error) {
	entries, err := os.ReadDir(m.cfg.BackupDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read backup directory: %w", err)
	}

	var backups []BackupInfo
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		if !strings.HasSuffix(entry.Name(), ".tar.gz") && !strings.HasSuffix(entry.Name(), ".tar.gz.enc") {
			continue
		}

		info, err := entry.Info()
		if err != nil {
			m.logger.Warn("failed to stat backup file", "name", entry.Name(), "error", err)
			continue
		}

		backups = append(backups, BackupInfo{
			Path:      filepath.Join(m.cfg.BackupDir, entry.Name()),
			Name:      entry.Name(),
			Size:      info.Size(),
			CreatedAt: info.ModTime(),
		})
	}

	// Sort newest first.
	sort.Slice(backups, func(i, j int) bool {
		return backups[i].CreatedAt.After(backups[j].CreatedAt)
	})

	return backups, nil
}

// GetJobStatus returns the current status of a backup/restore job.
func (m *Manager) GetJobStatus(ctx context.Context, jobID string) (*repository.BackupJob, error) {
	return m.repo.GetByID(ctx, jobID)
}

// ListJobs returns recent backup jobs.
func (m *Manager) ListJobs(ctx context.Context, limit int) ([]repository.BackupJob, error) {
	return m.repo.List(ctx, limit)
}

// -----------------------------------------------------------------------
// Internal helpers
// -----------------------------------------------------------------------

// dumpDatabase runs pg_dump and writes the output to dstPath.
func (m *Manager) dumpDatabase(ctx context.Context, dstPath string) error {
	args := []string{
		"--host", m.cfg.DBHost,
		"--port", fmt.Sprintf("%d", m.cfg.DBPort),
		"--username", m.cfg.DBUser,
		"--dbname", m.cfg.DBName,
		"--no-password",
		"--clean",
		"--if-exists",
		"--file", dstPath,
	}

	cmd := exec.CommandContext(ctx, "pg_dump", args...)
	cmd.Env = append(os.Environ(), fmt.Sprintf("PGPASSWORD=%s", m.cfg.DBPassword))

	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("pg_dump failed: %w: %s", err, string(output))
	}

	// Verify the dump is non-empty.
	info, err := os.Stat(dstPath)
	if err != nil {
		return fmt.Errorf("stat database dump: %w", err)
	}
	if info.Size() == 0 {
		return fmt.Errorf("database dump is empty")
	}

	m.logger.Info("database dump complete", "path", dstPath, "size_bytes", info.Size())
	return nil
}

// dumpDatabaseViaDocker writes a pg_dump of the database to dstPath by running
// pg_dump inside the Postgres container as the superuser via `docker exec`. It is
// the host CLI backup path (the create-side twin of restoreDatabaseViaDocker):
// the host running `vectis backup create` cannot resolve the Docker-internal
// "postgres" hostname and may not have pg_dump installed, so it dumps in-container
// over the local socket as the superuser instead. (Finding B follow-up, 2026-05-30
// Scenario-B DR drill.) The integration test overrides dumpDBFn with the
// TCP-based dumpDatabase because CI has no DB container to exec into.
func (m *Manager) dumpDatabaseViaDocker(ctx context.Context, dstPath string) error {
	out, err := os.Create(dstPath)
	if err != nil {
		return fmt.Errorf("create database dump file: %w", err)
	}
	defer out.Close()

	args := []string{"exec"}
	if m.cfg.SuperuserPassword != "" {
		// Pass the env NAME only in argv and supply the value via the docker
		// client's own environment, so the password never appears in `ps`/process
		// listings (matches restoreDatabaseViaDocker).
		args = append(args, "-e", "PGPASSWORD")
	}
	args = append(args,
		m.cfg.DBContainer,
		"pg_dump",
		"-U", m.cfg.DBSuperuser,
		"-d", m.cfg.DBName,
		"--no-password",
		"--clean",
		"--if-exists",
	)

	cmd := exec.CommandContext(ctx, "docker", args...)
	if m.cfg.SuperuserPassword != "" {
		cmd.Env = append(os.Environ(), "PGPASSWORD="+m.cfg.SuperuserPassword)
	}
	var stderr strings.Builder
	cmd.Stdout = out
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("docker exec pg_dump failed: %w: %s", err, stderr.String())
	}

	info, err := os.Stat(dstPath)
	if err != nil {
		return fmt.Errorf("stat database dump: %w", err)
	}
	if info.Size() == 0 {
		return fmt.Errorf("database dump is empty")
	}

	m.logger.Info("database dump complete via docker exec",
		"container", m.cfg.DBContainer, "path", dstPath, "size_bytes", info.Size())
	return nil
}

// restoreDatabase restores a database from a SQL dump using psql.
func (m *Manager) restoreDatabase(ctx context.Context, dumpPath string) error {
	args := []string{
		"--host", m.cfg.DBHost,
		"--port", fmt.Sprintf("%d", m.cfg.DBPort),
		"--username", m.cfg.DBUser,
		"--dbname", m.cfg.DBName,
		"--no-password",
		"--single-transaction",
		"--file", dumpPath,
	}

	cmd := exec.CommandContext(ctx, "psql", args...)
	cmd.Env = append(os.Environ(), fmt.Sprintf("PGPASSWORD=%s", m.cfg.DBPassword))

	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("psql restore failed: %w: %s", err, string(output))
	}

	m.logger.Info("database restored", "path", dumpPath)
	return nil
}

// restoreDatabaseViaDocker loads a SQL dump into the Postgres container as the
// superuser via `docker exec`. This is the production (host) restore path: the
// host running `vectis backup restore` cannot resolve the Docker-internal
// "postgres" hostname, may not have psql installed, and the app user cannot
// restore superuser-owned extension objects (pgcrypto fails with
// "must be owner of extension"). Executing psql inside the container as the
// superuser over the local socket sidesteps all three. (Finding B, 2026-05-30
// Scenario-B DR drill.) The integration test overrides restoreDBFn with the
// TCP-based restoreDatabase because CI has no DB container to exec into.
func (m *Manager) restoreDatabaseViaDocker(ctx context.Context, dumpPath string) error {
	f, err := os.Open(dumpPath)
	if err != nil {
		return fmt.Errorf("open database dump: %w", err)
	}
	defer f.Close()

	args := []string{"exec", "-i"}
	if m.cfg.SuperuserPassword != "" {
		// Belt-and-suspenders: the local socket connection is usually trust/peer
		// (no password), but pass it in case pg_hba requires it. Pass the env
		// NAME only in argv and supply the value via the docker client's own
		// environment, so the password never appears in `ps`/process listings.
		args = append(args, "-e", "PGPASSWORD")
	}
	args = append(args,
		m.cfg.DBContainer,
		"psql",
		"-U", m.cfg.DBSuperuser,
		"-d", m.cfg.DBName,
		"-v", "ON_ERROR_STOP=1",
		"--single-transaction",
	)

	cmd := exec.CommandContext(ctx, "docker", args...)
	if m.cfg.SuperuserPassword != "" {
		cmd.Env = append(os.Environ(), "PGPASSWORD="+m.cfg.SuperuserPassword)
	}
	cmd.Stdin = f
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("docker exec psql restore failed: %w: %s", err, string(output))
	}

	m.logger.Info("database restored via docker exec", "container", m.cfg.DBContainer, "path", dumpPath)
	return nil
}

// ensureDBUp brings the Postgres service up (idempotent) and waits for it to
// accept connections, so the docker-exec DB restore has a live target after the
// preceding stop took everything down.
func (m *Manager) ensureDBUp(ctx context.Context) error {
	up := exec.CommandContext(ctx, "docker", "compose",
		"-f", m.cfg.ComposePath,
		"up", "-d", m.cfg.DBService,
	)
	if output, err := up.CombinedOutput(); err != nil {
		return fmt.Errorf("docker compose up -d %s: %w: %s", m.cfg.DBService, err, string(output))
	}

	// Wait (bounded) for Postgres to be ready for connections.
	for i := 0; i < 30; i++ {
		check := exec.CommandContext(ctx, "docker", "exec",
			m.cfg.DBContainer, "pg_isready", "-U", m.cfg.DBSuperuser,
		)
		if err := check.Run(); err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
	return fmt.Errorf("postgres (%s) did not become ready after restart", m.cfg.DBContainer)
}

// archiveDirectory creates a tar of a directory. If the source directory
// does not exist, returns os.ErrNotExist. It is archiveDirectoryExcluding
// with an empty exclude set.
func (m *Manager) archiveDirectory(ctx context.Context, srcDir, dstPath string) error {
	return m.archiveDirectoryExcluding(ctx, srcDir, dstPath, nil)
}

// archiveDirectoryExcluding creates a tar of a directory, excluding files
// whose base name is in the exclude set. Used to keep secrets out of backups.
func (m *Manager) archiveDirectoryExcluding(ctx context.Context, srcDir, dstPath string, exclude map[string]bool) error {
	if _, err := os.Stat(srcDir); err != nil {
		return err
	}

	args := []string{"-cf", dstPath, "-C", filepath.Dir(srcDir)}
	for name := range exclude {
		args = append(args, "--exclude", name)
	}
	args = append(args, filepath.Base(srcDir))

	cmd := exec.CommandContext(ctx, "tar", args...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("tar failed for %s: %w: %s", srcDir, err, string(output))
	}

	return nil
}

// restoreDirectory replaces the contents of targetDir with the contents of a tar
// archive, without ever removing the live data until the replacement has been
// fully extracted and verified (audit F-R1). Restore is exactly when things are
// already broken, so a truncated/corrupt archive (interrupted create, disk-full,
// partial upload) must fail harmlessly with the existing install intact — a
// restore that can destroy the data it was meant to recover, with no rollback,
// is a DR footgun.
//
// Staging is created INSIDE targetDir so it always lands on the same filesystem
// as the final content — this works whether targetDir is an ordinary directory
// or its own mountpoint (e.g. a dedicated MailDataDir volume), and the swap is a
// series of same-filesystem renames with no EXDEV copy and no EBUSY from trying
// to rename a mountpoint (audit U-2). Trade-off: the staged copy coexists with
// the live data until the swap, so restore transiently needs ~2x the directory's
// size free on that volume (audit U-3) — inherent to extracting and verifying
// before wiping.
func (m *Manager) restoreDirectory(ctx context.Context, archivePath, targetDir string, preserveGlobs ...string) error {
	base := filepath.Base(targetDir)
	if err := os.MkdirAll(targetDir, 0o755); err != nil {
		return fmt.Errorf("create target dir: %w", err)
	}

	// Stash files that must survive the restore. The config restore passes
	// "secrets.yaml*": secrets are NEVER in a backup (excluded for security), so
	// without this the swap below would drop /etc/vectis/secrets.yaml and leave
	// the install unbootable — a DR-breaking bug found by the 2026-05-30
	// Scenario-B drill (Finding E). Copied out of the LIVE target (untouched at
	// this point) and folded into the staged replacement before the swap.
	stash, err := os.MkdirTemp("", "vectis-restore-keep-*")
	if err != nil {
		return fmt.Errorf("create preserve stash: %w", err)
	}
	defer os.RemoveAll(stash)
	var preserved []string
	for _, glob := range preserveGlobs {
		matches, _ := filepath.Glob(filepath.Join(targetDir, glob))
		for _, src := range matches {
			// Only regular files are stashed. If a glob ever matched a directory
			// (or symlink/socket), copyFilePreserve's ReadFile would fail and
			// abort the entire restore — DR code must not abort on an edge like
			// that. In practice secrets.yaml* are always regular files.
			fi, statErr := os.Stat(src)
			if statErr != nil {
				return fmt.Errorf("stat preserved file %s: %w", src, statErr)
			}
			if !fi.Mode().IsRegular() {
				if m.logger != nil {
					m.logger.Warn("restore: skipping non-regular preserved match", "path", src, "mode", fi.Mode().String())
				}
				continue
			}
			pbase := filepath.Base(src)
			if err := copyFilePreserve(src, filepath.Join(stash, pbase)); err != nil {
				return fmt.Errorf("stash preserved file %s: %w", src, err)
			}
			preserved = append(preserved, pbase)
		}
	}

	// Extract into a staging dir INSIDE targetDir (always same filesystem as the
	// final content). The archive contains `base` as its top-level directory, so
	// it lands at staging/base. A failure here leaves the live target completely
	// untouched.
	staging, err := os.MkdirTemp(targetDir, ".vectis-restore-stage-*")
	if err != nil {
		return fmt.Errorf("create restore staging dir: %w", err)
	}
	defer os.RemoveAll(staging)

	cmd := exec.CommandContext(ctx, "tar", "-xf", archivePath, "-C", staging)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("tar extract failed for %s: %w: %s", archivePath, err, string(output))
	}

	// Verify the archive actually produced the expected directory before we touch
	// the live target — guards against a truncated inner tar that extracted
	// nothing useful (validateArchive only checks the outer .tar.gz). Lstat, not
	// Stat, so a symlinked top-level entry can't masquerade as the real directory
	// and be swapped in / written through (audit U-5).
	staged := filepath.Join(staging, base)
	if fi, statErr := os.Lstat(staged); statErr != nil || !fi.IsDir() {
		return fmt.Errorf("restore archive did not contain expected directory %q", base)
	}

	// Fold the preserved files into the staged copy so the swapped-in content
	// carries them.
	for _, pbase := range preserved {
		if err := copyFilePreserve(filepath.Join(stash, pbase), filepath.Join(staged, pbase)); err != nil {
			return fmt.Errorf("restore preserved file %s: %w", pbase, err)
		}
	}

	// Swap: the replacement is now fully staged and verified, so it is finally
	// safe to drop the live content. Remove every existing child of targetDir
	// except the staging dir, then move the staged children into place with
	// same-filesystem renames. targetDir itself is never renamed, so a mountpoint
	// target is fine.
	stagingName := filepath.Base(staging)
	entries, err := os.ReadDir(targetDir)
	if err != nil {
		return fmt.Errorf("read target dir: %w", err)
	}
	for _, e := range entries {
		if e.Name() == stagingName {
			continue
		}
		if err := os.RemoveAll(filepath.Join(targetDir, e.Name())); err != nil {
			return fmt.Errorf("clear target entry %s: %w", e.Name(), err)
		}
	}
	stagedEntries, err := os.ReadDir(staged)
	if err != nil {
		return fmt.Errorf("read staged dir: %w", err)
	}
	for _, e := range stagedEntries {
		from := filepath.Join(staged, e.Name())
		to := filepath.Join(targetDir, e.Name())
		if err := os.Rename(from, to); err != nil {
			return fmt.Errorf("move restored entry %s into place: %w", e.Name(), err)
		}
	}

	return nil
}

// copyFilePreserve copies src to dst preserving its permission bits. Used to
// stash and restore files (e.g. secrets.yaml) across a directory restore.
// (Only the permission bits are carried, not setuid/setgid/sticky — adequate
// for the 0600 secrets file this is used on.)
func copyFilePreserve(src, dst string) error {
	info, err := os.Stat(src)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, data, info.Mode().Perm())
}

// createFinalArchive creates a tar.gz of the assembled backup directory.
func (m *Manager) createFinalArchive(ctx context.Context, srcDir, dstPath string) error {
	// Guard against self-referential tar: if dstPath sits inside srcDir (the
	// encrypted flow's staging pattern — tmpDir/backup.tar.gz with srcDir=tmpDir),
	// tar races with itself because the output file grows while the parent
	// directory is being walked, triggering "file changed as we read it" → exit 1.
	// Write to a temp directory next to srcDir, then rename into place.
	absSrc, _ := filepath.Abs(srcDir)
	absDst, _ := filepath.Abs(dstPath)
	writePath := dstPath
	if strings.HasPrefix(absDst, absSrc+string(filepath.Separator)) {
		tmpDir, err := os.MkdirTemp(filepath.Dir(absSrc), "vectis-backup-final-*")
		if err != nil {
			return fmt.Errorf("create temp directory for the archive: %w", err)
		}
		defer os.RemoveAll(tmpDir)
		writePath = filepath.Join(tmpDir, filepath.Base(dstPath))
	}
	// Only for the owner, like the encrypted archives: it holds mail, password
	// hashes and DKIM keys. tar keeps the mode of a file that is already there.
	f, err := os.OpenFile(writePath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return fmt.Errorf("create final archive: %w", err)
	}
	f.Close()

	cmd := exec.CommandContext(ctx, "tar",
		"-czf", writePath,
		"-C", srcDir,
		".",
	)

	output, err := cmd.CombinedOutput()
	if err != nil {
		os.Remove(writePath)
		return fmt.Errorf("create final archive: %w: %s", err, string(output))
	}

	if writePath != dstPath {
		if err := os.Rename(writePath, dstPath); err != nil {
			os.Remove(writePath)
			return fmt.Errorf("move archive into place: %w", err)
		}
	}

	return nil
}

// validateArchive checks that the archive is a valid tar.gz (or .tar.gz.enc) file.
func (m *Manager) validateArchive(ctx context.Context, archivePath string) error {
	f, err := os.Open(archivePath)
	if err != nil {
		return fmt.Errorf("archive file not found: %w", err)
	}
	defer f.Close()

	// Encrypted archives: FULLY stream-decrypt (O(chunk) memory) and scan the
	// tar. For VXB2 this proves crypto integrity end to end — a truncated or
	// tampered archive fails the AEAD/final-flag checks here instead of surfacing
	// as an undetected partial at restore. (A first-chunk probe would miss tail
	// truncation, so nothing short of a full decrypt is enough.)
	if strings.HasSuffix(archivePath, ".enc") {
		if m.cfg.EncryptionKey == "" {
			return fmt.Errorf("backup is encrypted but no encryption key is configured")
		}
		pr, pw := io.Pipe()
		var decErr error
		done := make(chan struct{})
		go func() {
			decErr = decryptStream(pw, f, m.cfg.EncryptionKey)
			pw.CloseWithError(decErr)
			close(done)
		}()
		// Read the decrypted plaintext through a ctx-aware reader so a cancelled
		// context (restore deadline / shutdown) aborts the read; closing the pipe
		// then unblocks and stops the decrypt goroutine. The old plaintext path
		// had this cancellation via exec.CommandContext(tar).
		cpr := newCtxReader(ctx, pr)
		hasDB, verr := validateTarGzStream(cpr)
		if verr != nil {
			pr.CloseWithError(verr) // stop the decrypt goroutine early
			<-done
			return fmt.Errorf("archive validation failed: %w", verr)
		}
		// tar's logical EOF (two zero blocks) precedes the physical end, so
		// validateTarGzStream returns before the archive tail is decrypted. Drain
		// the rest so the decrypt goroutine verifies the TAIL (final-flag, tail
		// AEAD tag, gzip footer) — otherwise a tail-truncated or tampered archive
		// passes — then surface the goroutine's error.
		if _, derr := io.Copy(io.Discard, cpr); derr != nil {
			pr.CloseWithError(derr)
			<-done
			return fmt.Errorf("archive validation failed: %w", derr)
		}
		pr.CloseWithError(nil)
		<-done
		if decErr != nil {
			return fmt.Errorf("archive decrypt validation failed: %w", decErr)
		}
		if !hasDB {
			m.logger.Warn("backup archive missing database.sql — partial backup")
		}
		return nil
	}

	// Plaintext .tar.gz: stream the listing (no whole-archive/whole-listing
	// buffer), through the ctx-aware reader so cancellation is honoured.
	hasDB, err := validateTarGzStream(newCtxReader(ctx, f))
	if err != nil {
		return fmt.Errorf("archive validation failed: %w", err)
	}
	if !hasDB {
		m.logger.Warn("backup archive missing database.sql — partial backup")
	}
	return nil
}

// ctxReader aborts a Read when ctx is cancelled, giving the streaming validate
// path the cancellation the old exec.CommandContext(tar) provided.
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func newCtxReader(ctx context.Context, r io.Reader) *ctxReader {
	return &ctxReader{ctx: ctx, r: r}
}

func (c *ctxReader) Read(p []byte) (int, error) {
	if c.ctx != nil {
		if err := c.ctx.Err(); err != nil {
			return 0, err
		}
	}
	return c.r.Read(p)
}

// validateTarGzStream reads a gzip'd tar stream, verifying it parses cleanly and
// reporting whether it contains a database.sql member. It streams entry headers
// (O(entry), not O(archive)) and never buffers the whole listing.
func validateTarGzStream(r io.Reader) (hasDB bool, err error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return false, fmt.Errorf("open gzip: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		h, nerr := tr.Next()
		if nerr == io.EOF {
			return hasDB, nil
		}
		if nerr != nil {
			return hasDB, fmt.Errorf("read tar: %w", nerr)
		}
		if strings.HasSuffix(h.Name, "database.sql") {
			hasDB = true
		}
	}
}

// stopServices stops all Docker Compose services.
func (m *Manager) stopServices(ctx context.Context) error {
	cmd := exec.CommandContext(ctx, "docker", "compose",
		"-f", m.cfg.ComposePath,
		"stop",
	)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("docker compose stop: %w: %s", err, string(output))
	}
	return nil
}

// startServices starts all Docker Compose services.
func (m *Manager) startServices(ctx context.Context) error {
	cmd := exec.CommandContext(ctx, "docker", "compose",
		"-f", m.cfg.ComposePath,
		"up", "-d",
	)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("docker compose up: %w: %s", err, string(output))
	}
	return nil
}

// healthCheck runs docker compose ps to verify services are running.
func (m *Manager) healthCheck(ctx context.Context) error {
	// Give services a moment to start.
	cmd := exec.CommandContext(ctx, "docker", "compose",
		"-f", m.cfg.ComposePath,
		"ps", "--format", "json",
	)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("health check failed: %w: %s", err, string(output))
	}

	m.logger.Info("health check output", "output", string(output))
	return nil
}

const (
	// backupMagicV1 prefixes archives whose key was derived with the salted,
	// memory-hard Argon2id KDF (#177). Its absence marks a legacy archive whose
	// key was a bare SHA-256 of the passphrase; decryptFile still reads those so
	// backups taken before the format change remain restorable.
	backupMagicV1 = "VXB1"
	backupSaltLen = 16
	// Argon2id parameters for backup key derivation. Backups are encrypted and
	// decrypted rarely (not on a hot path), so the KDF runs once per archive —
	// a 64 MB / t=3 / p=4 cost is comfortably affordable and makes offline brute
	// force of a weak passphrase expensive.
	backupArgonTime    = 3
	backupArgonMemory  = 64 * 1024 // 64 MB
	backupArgonThreads = 4
	backupKeyLen       = 32 // AES-256
)

// deriveKeyArgon2 stretches a passphrase into a 32-byte AES-256 key using
// Argon2id with a per-archive random salt (#177). The salt defeats
// precomputation/rainbow tables and ensures two archives never share a key even
// under the same passphrase; the memory-hard KDF makes brute force costly.
func deriveKeyArgon2(passphrase string, salt []byte) []byte {
	return argon2.IDKey([]byte(passphrase), salt, backupArgonTime, backupArgonMemory, backupArgonThreads, backupKeyLen)
}

// deriveKeyLegacy is the pre-#177 derivation: a bare, unsalted SHA-256 of the
// passphrase. Retained ONLY to decrypt archives written before the format
// change; never used to encrypt new archives.
func deriveKeyLegacy(passphrase string) []byte {
	h := sha256.Sum256([]byte(passphrase))
	return h[:]
}

// encryptFile encrypts srcPath into a VXB2 streaming archive at dstPath in
// O(chunk) memory (see stream.go), writes it atomically (.tmp -> fsync ->
// rename), and self-verifies that the archive round-trips to exactly the source
// length BEFORE publishing it — so a corrupt or unverifiable archive surfaces as
// a failed backup, never as silent data-loss discovered at restore time.
func encryptFile(srcPath, dstPath, passphrase string) error {
	fi, err := os.Stat(srcPath)
	if err != nil {
		return fmt.Errorf("stat plaintext: %w", err)
	}
	srcSize := fi.Size()

	src, err := os.Open(srcPath)
	if err != nil {
		return fmt.Errorf("open plaintext: %w", err)
	}
	defer src.Close()

	tmpPath := dstPath + ".tmp"
	tmp, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return fmt.Errorf("create archive temp: %w", err)
	}
	bw := bufio.NewWriterSize(tmp, 128*1024)
	if err := streamEncrypt(bw, src, passphrase); err != nil {
		tmp.Close()
		os.Remove(tmpPath)
		return err
	}
	if err := bw.Flush(); err != nil {
		tmp.Close()
		os.Remove(tmpPath)
		return fmt.Errorf("flush archive: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		os.Remove(tmpPath)
		return fmt.Errorf("fsync archive: %w", err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpPath)
		return fmt.Errorf("close archive: %w", err)
	}

	// Self-verify the just-written archive before publishing: stream-decrypt to a
	// discard sink and confirm it recovers exactly srcSize bytes with a valid
	// final chunk. Only a verified archive is renamed into place.
	vf, err := os.Open(tmpPath)
	if err != nil {
		os.Remove(tmpPath)
		return fmt.Errorf("reopen archive for verify: %w", err)
	}
	verr := verifyVXB2(bufio.NewReaderSize(vf, 128*1024), passphrase, srcSize)
	vf.Close()
	if verr != nil {
		os.Remove(tmpPath)
		return verr
	}

	if err := os.Rename(tmpPath, dstPath); err != nil {
		os.Remove(tmpPath)
		return fmt.Errorf("publish archive: %w", err)
	}
	return nil
}

// decryptFile decrypts a backup archive at srcPath to dstPath, streaming the
// current VXB2 format in O(chunk) memory and falling back to the whole-file path
// for pre-existing VXB1 (salted Argon2id) and legacy (unsalted SHA-256)
// archives. Output is written atomically (.tmp -> rename).
func decryptFile(srcPath, dstPath, passphrase string) error {
	src, err := os.Open(srcPath)
	if err != nil {
		return fmt.Errorf("open encrypted file: %w", err)
	}
	defer src.Close()

	tmpPath := dstPath + ".tmp"
	tmp, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return fmt.Errorf("create decrypt temp: %w", err)
	}
	bw := bufio.NewWriterSize(tmp, 128*1024)

	err = decryptStream(bw, src, passphrase)
	if err == nil {
		err = bw.Flush()
	}
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, dstPath); err != nil {
		os.Remove(tmpPath)
		return fmt.Errorf("publish decrypted file: %w", err)
	}
	return nil
}

// decryptStream decrypts an open archive to dst, dispatching on the leading
// magic: VXB2 streams in O(chunk) memory; VXB1/legacy fall back to the
// size-capped whole-file path. src is rewound to the start before decrypting.
func decryptStream(dst io.Writer, src *os.File, passphrase string) error {
	magic := make([]byte, len(streamMagicV2))
	if _, err := io.ReadFull(src, magic); err != nil {
		return fmt.Errorf("read archive magic: %w", err)
	}
	if _, err := src.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("seek archive: %w", err)
	}
	if string(magic) == streamMagicV2 {
		return streamDecrypt(dst, bufio.NewReaderSize(src, 128*1024), passphrase)
	}
	return decryptWholeFile(dst, src, passphrase)
}

// decryptWholeFile handles pre-VXB2 archives (VXB1 salted-Argon2id, or legacy
// unsalted SHA-256), which are not streamable. It reads the whole archive into
// memory (bounded by legacyWholeFileMax unless VECTIS_ALLOW_LARGE_LEGACY_RESTORE
// is set) and GCM-Opens it. The cap stops a bit-flipped VXB2->VXB1 magic from
// routing a large archive down this 2x-RAM path (OOM DoS); a genuine large
// legacy restore sets the override and runs where memory is ample (host CLI).
func decryptWholeFile(dst io.Writer, src io.Reader, passphrase string) error {
	if s, ok := src.(io.Seeker); ok {
		if _, err := s.Seek(0, io.SeekStart); err != nil {
			return fmt.Errorf("seek archive: %w", err)
		}
	}
	limit := int64(legacyWholeFileMax)
	if os.Getenv(allowLargeLegacyEnv) == "1" {
		limit = 1 << 62
	}
	data, err := io.ReadAll(io.LimitReader(src, limit+1))
	if err != nil {
		return fmt.Errorf("read encrypted file: %w", err)
	}
	if int64(len(data)) > limit {
		return fmt.Errorf("legacy (non-VXB2) archive exceeds %d bytes; refusing whole-file decrypt to avoid OOM — set %s=1 and restore where memory is ample", limit, allowLargeLegacyEnv)
	}

	var key, body []byte
	if len(data) >= len(backupMagicV1) && string(data[:len(backupMagicV1)]) == backupMagicV1 {
		rest := data[len(backupMagicV1):]
		if len(rest) < backupSaltLen {
			return fmt.Errorf("encrypted file is too short")
		}
		key = deriveKeyArgon2(passphrase, rest[:backupSaltLen])
		body = rest[backupSaltLen:]
	} else {
		// Legacy archive: nonce || ciphertext, keyed by bare SHA-256.
		key = deriveKeyLegacy(passphrase)
		body = data
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return fmt.Errorf("create cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return fmt.Errorf("create GCM: %w", err)
	}
	nonceSize := gcm.NonceSize()
	if len(body) < nonceSize {
		return fmt.Errorf("encrypted file is too short")
	}
	nonce, ciphertext := body[:nonceSize], body[nonceSize:]
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return fmt.Errorf("decrypt failed (wrong key?): %w", err)
	}
	if _, err := dst.Write(plaintext); err != nil {
		return fmt.Errorf("write decrypted file: %w", err)
	}
	return nil
}
