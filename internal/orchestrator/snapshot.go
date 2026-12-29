package orchestrator

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Veltara-Works/vectis/internal/database"
)

// SnapshotManager handles pg_dump snapshot creation and restoration.
// Snapshots are plain-SQL files stored under Config.SnapshotDir.
type SnapshotManager struct {
	cfg    Config
	logger *slog.Logger
	load   func(context.Context, io.Reader) error
}

// NewSnapshotManager creates a SnapshotManager.
func NewSnapshotManager(cfg Config, logger *slog.Logger) *SnapshotManager {
	sm := &SnapshotManager{
		cfg:    cfg,
		logger: logger,
	}
	sm.load = sm.loadInContainer
	return sm
}

// SnapshotInfo describes a snapshot file on disk.
type SnapshotInfo struct {
	Path      string    `json:"path"`
	Name      string    `json:"name"`
	Size      int64     `json:"size"`
	CreatedAt time.Time `json:"created_at"`
}

// CreateSnapshot runs pg_dump and writes the output to a timestamped SQL file
// under the configured snapshot directory. Returns the full path of the snapshot.
func (sm *SnapshotManager) CreateSnapshot(ctx context.Context) (string, error) {
	// Ensure the snapshot directory exists.
	if err := os.MkdirAll(sm.cfg.SnapshotDir, 0700); err != nil {
		return "", fmt.Errorf("create snapshot directory %s: %w", sm.cfg.SnapshotDir, err)
	}

	timestamp := time.Now().UTC().Format("20060102-150405")
	filename := fmt.Sprintf("pre-update-%s.sql", timestamp)
	snapshotPath := filepath.Join(sm.cfg.SnapshotDir, filename)

	sm.logger.Info("creating database snapshot",
		"path", snapshotPath,
		"database", sm.cfg.DBName,
		"host", sm.cfg.DBHost,
	)

	// Build pg_dump command. We use --clean so the dump can be restored onto
	// an existing database (drops objects before re-creating them).
	args := []string{
		"--host", sm.cfg.DBHost,
		"--port", fmt.Sprintf("%d", sm.cfg.DBPort),
		"--username", sm.cfg.DBUser,
		"--dbname", sm.cfg.DBName,
		"--no-password",
		"--clean",
		"--if-exists",
		"--file", snapshotPath,
	}

	cmd := exec.CommandContext(ctx, "pg_dump", args...)
	// Supply the password via PGPASSWORD environment variable.
	cmd.Env = append(os.Environ(), fmt.Sprintf("PGPASSWORD=%s", sm.cfg.DBPassword))

	output, err := cmd.CombinedOutput()
	if err != nil {
		sm.logger.Error("pg_dump failed",
			"error", err,
			"output", string(output),
		)
		return "", fmt.Errorf("pg_dump failed: %w: %s", err, string(output))
	}

	// Verify the file was created and is non-empty.
	info, err := os.Stat(snapshotPath)
	if err != nil {
		return "", fmt.Errorf("stat snapshot file: %w", err)
	}
	if info.Size() == 0 {
		return "", fmt.Errorf("snapshot file is empty: %s", snapshotPath)
	}

	sm.logger.Info("snapshot created",
		"path", snapshotPath,
		"size_bytes", info.Size(),
	)

	return snapshotPath, nil
}

// RestoreSnapshot replaces the whole database with a snapshot. After an error the
// database is as it was.
func (sm *SnapshotManager) RestoreSnapshot(ctx context.Context, snapshotPath string) error {
	f, err := os.Open(snapshotPath)
	if err != nil {
		return fmt.Errorf("open snapshot: %w", err)
	}
	defer f.Close()
	sm.logger.Info("restoring database from snapshot", "path", snapshotPath, "database", sm.cfg.DBName)
	if err := sm.load(ctx, f); err != nil {
		sm.logger.Error("loading the snapshot failed", "error", err)
		return fmt.Errorf("load snapshot, the database is unchanged: %w", err)
	}
	sm.logger.Info("snapshot restored", "path", snapshotPath)
	return nil
}

// loadInContainer loads a snapshot as the superuser, see database.LoadDump.
func (sm *SnapshotManager) loadInContainer(ctx context.Context, snapshot io.Reader) error {
	return database.LoadDump(database.ContainerPSQL(ctx, containerName("postgres"), "postgres", sm.cfg.DBName, ""), snapshot)
}

// snapshotSchema returns which structure the database has in a snapshot: the row of
// schema_migrations, version and dirty flag, such as "29\tf".
func snapshotSchema(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("open snapshot: %w", err)
	}
	defer f.Close()
	r := bufio.NewReader(f) // not a Scanner: a row of the database can be very long
	for next := false; ; {
		line, err := r.ReadString('\n')
		if next && line != "\\.\n" && err == nil {
			return strings.TrimSuffix(line, "\n"), nil
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return "", fmt.Errorf("read snapshot: %w", err)
		}
		if next || err != nil {
			return "", fmt.Errorf("snapshot %s doesn't say which version of the database it has", path)
		}
		next = strings.HasPrefix(line, "COPY public.schema_migrations (version, dirty) FROM stdin")
	}
}

// ListSnapshots returns all snapshot files in the snapshot directory, sorted
// by modification time (newest first).
func (sm *SnapshotManager) ListSnapshots() ([]SnapshotInfo, error) {
	entries, err := os.ReadDir(sm.cfg.SnapshotDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil // No snapshots directory yet.
		}
		return nil, fmt.Errorf("read snapshot directory: %w", err)
	}

	var snapshots []SnapshotInfo
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		if !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}

		info, err := entry.Info()
		if err != nil {
			sm.logger.Warn("failed to stat snapshot file", "name", entry.Name(), "error", err)
			continue
		}

		snapshots = append(snapshots, SnapshotInfo{
			Path:      filepath.Join(sm.cfg.SnapshotDir, entry.Name()),
			Name:      entry.Name(),
			Size:      info.Size(),
			CreatedAt: info.ModTime(),
		})
	}

	// Sort newest first.
	sort.Slice(snapshots, func(i, j int) bool {
		return snapshots[i].CreatedAt.After(snapshots[j].CreatedAt)
	})

	return snapshots, nil
}
