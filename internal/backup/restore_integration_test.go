//go:build integration

package backup

// Backup -> disaster -> restore round-trip against a real Postgres. This is
// the P8-H3 "backup/restore CI lane": it proves the documented disaster-
// recovery path actually round-trips data, not just that the code compiles.
//
// It exercises the real Manager.Create / Manager.Restore (pg_dump + psql +
// tar + AES-256-GCM encryption), only stubbing out the docker-compose
// service control — CI has no compose stack to stop/start, and that step is
// orchestration, not data integrity.
//
// Requires: a reachable Postgres (defaults match the CI service container)
// and pg_dump/psql whose version is >= the server (17). Run with:
//   go test -tags integration ./internal/backup/ -run TestBackupRestore -v

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Veltara-Works/vectis/internal/database"
)

func TestBackupRestoreRoundTrip(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelWarn}))
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Second)
	defer cancel()

	dbCfg := database.Config{
		Host:     envOr("VECTIS_TEST_PG_HOST", "127.0.0.1"),
		Port:     envOrInt("VECTIS_TEST_PG_PORT", 5432),
		Name:     envOr("VECTIS_TEST_PG_DB", "vectis"),
		User:     envOr("VECTIS_TEST_PG_USER", "postgres"),
		Password: envOr("VECTIS_TEST_PG_PASSWORD", "vectis_dev_super"),
	}
	pool, err := database.NewPool(ctx, dbCfg, logger)
	if err != nil {
		t.Fatalf("connect postgres: %v", err)
	}
	defer pool.Close()

	// Migrations give the dump a realistic schema (and the backup_jobs table
	// the Manager writes its job records into).
	if err := database.RunMigrations(dbCfg.DSN(), logger); err != nil {
		t.Fatalf("run migrations: %v", err)
	}

	// Canary row in a dedicated table — an unambiguous assertion that survives
	// schema churn elsewhere.
	token := "dr-canary-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	mustExec(ctx, t, pool, `CREATE TABLE IF NOT EXISTS dr_canary (token text PRIMARY KEY)`)
	t.Cleanup(func() {
		c, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, _ = pool.Exec(c, `DROP TABLE IF EXISTS dr_canary`)
	})
	mustExec(ctx, t, pool, `INSERT INTO dr_canary (token) VALUES ($1)`, token)

	// Temp trees standing in for the on-host backup/data/config/dkim dirs.
	root := t.TempDir()
	cfg := DefaultConfig()
	cfg.BackupDir = filepath.Join(root, "backups")
	cfg.MailDataDir = filepath.Join(root, "mail")
	cfg.DKIMDir = filepath.Join(root, "dkim")
	cfg.ConfigDir = filepath.Join(root, "etc-vectis")
	cfg.SnapshotDir = filepath.Join(root, "snapshots")
	cfg.DBHost, cfg.DBPort = dbCfg.Host, dbCfg.Port
	cfg.DBName, cfg.DBUser, cfg.DBPassword = dbCfg.Name, dbCfg.User, dbCfg.Password
	cfg.ComposePath = filepath.Join(root, "nonexistent-compose.yml") // never invoked
	// Exercise the encrypted (.enc) path — this is what production uses.
	cfg.EncryptionKey = "test-encryption-key-round-trip-please"

	for _, d := range []string{cfg.BackupDir, cfg.MailDataDir, cfg.DKIMDir, cfg.ConfigDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// Sample payloads across all three archived trees.
	mailFile := filepath.Join(cfg.MailDataDir, "example.com", "alice", "cur", "msg1")
	dkimFile := filepath.Join(cfg.DKIMDir, "example.com.private")
	configFile := filepath.Join(cfg.ConfigDir, "config.yaml")
	secretsFile := filepath.Join(cfg.ConfigDir, "secrets.yaml") // must be excluded
	writeFile(t, mailFile, "From: a@example.com\nSubject: hi\n\nbody\n")
	writeFile(t, dkimFile, "FAKE-DKIM-PRIVATE-KEY\n")
	writeFile(t, configFile, "version: dr-test\n")
	writeFile(t, secretsFile, "db_password: must-not-be-archived\n")

	mgr := NewManager(pool, logger, cfg)
	// No compose stack in CI: make service control inert.
	mgr.stopServicesFn = func(context.Context) error { return nil }
	mgr.startServicesFn = func(context.Context) error { return nil }
	mgr.healthCheckFn = func(context.Context) error { return nil }
	// Production restore drives the DB via `docker exec` (Finding B fix); CI has
	// no DB container to exec into, so restore against the TCP test Postgres
	// (connected as the superuser via cfg.DBUser) and skip the DB bounce.
	mgr.restoreDBFn = mgr.restoreDatabase
	mgr.ensureDBUpFn = func(context.Context) error { return nil }
	mgr.mailDirFn = func(context.Context) (string, error) { return cfg.MailDataDir, nil }
	mgr.writeConfigFn = func(context.Context) error { return nil }

	// --- Back up ---
	archivePath, size, err := mgr.Create(ctx, nil)
	if err != nil {
		t.Fatalf("create backup: %v", err)
	}
	if size <= 0 {
		t.Fatalf("backup size = %d, want > 0", size)
	}
	if filepath.Ext(archivePath) != ".enc" {
		t.Fatalf("expected encrypted archive (.enc), got %q", archivePath)
	}
	if _, err := os.Stat(archivePath); err != nil {
		t.Fatalf("archive not written: %v", err)
	}

	// --- Simulate disaster: lose the DB row and the on-disk trees ---
	mustExec(ctx, t, pool, `DROP TABLE dr_canary`)
	for _, d := range []string{cfg.MailDataDir, cfg.DKIMDir, cfg.ConfigDir} {
		if err := os.RemoveAll(d); err != nil {
			t.Fatal(err)
		}
	}

	// The new server has an empty mail folder: Docker makes the volume.
	if err := os.Mkdir(cfg.MailDataDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// --- Restore ---
	if _, err := mgr.Restore(ctx, archivePath, nil); err != nil {
		t.Fatalf("restore: %v", err)
	}

	// --- DB round-tripped ---
	var got string
	if err := pool.QueryRow(ctx, `SELECT token FROM dr_canary`).Scan(&got); err != nil {
		t.Fatalf("canary row not restored: %v", err)
	}
	if got != token {
		t.Fatalf("canary token = %q, want %q", got, token)
	}

	// --- Files round-tripped ---
	assertFileContains(t, mailFile, "Subject: hi")
	assertFileContains(t, dkimFile, "FAKE-DKIM-PRIVATE-KEY")
	assertFileContains(t, configFile, "version: dr-test")

	// --- secrets.yaml was excluded from the backup (security guarantee) ---
	if _, err := os.Stat(secretsFile); !os.IsNotExist(err) {
		t.Fatalf("secrets.yaml must be absent after restore (excluded from backups); stat err = %v", err)
	}
}

// A dump that is loaded replaces the whole database, except that no erasure is
// forgotten. If that fails or is interrupted, the database stays as it is.
func TestBackupRestoreRoundTripDatabase(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Second)
	defer cancel()
	dbCfg := database.Config{
		Host:     envOr("VECTIS_TEST_PG_HOST", "127.0.0.1"),
		Port:     envOrInt("VECTIS_TEST_PG_PORT", 5432),
		Name:     envOr("VECTIS_TEST_PG_DB", "vectis"),
		User:     envOr("VECTIS_TEST_PG_USER", "postgres"),
		Password: envOr("VECTIS_TEST_PG_PASSWORD", "vectis_dev_super"),
	}
	if err := database.RunMigrations(dbCfg.DSN(), quietLogger()); err != nil {
		t.Fatal(err)
	}
	pool, err := database.NewPool(ctx, dbCfg, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	cfg := DefaultConfig()
	cfg.DBHost, cfg.DBPort = dbCfg.Host, dbCfg.Port
	cfg.DBName, cfg.DBUser, cfg.DBPassword = dbCfg.Name, dbCfg.User, dbCfg.Password
	mgr := NewManager(pool, quietLogger(), cfg)

	// The parts of a dump that depend on who loads it: an owner and rights.
	mustExec(ctx, t, pool, `DO $$ BEGIN CREATE ROLE dump_test NOLOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END $$`)
	mustExec(ctx, t, pool, `GRANT USAGE, CREATE ON SCHEMA public TO dump_test`)
	mustExec(ctx, t, pool, `CREATE TABLE dump_test (id int PRIMARY KEY)`)
	mustExec(ctx, t, pool, `ALTER TABLE dump_test OWNER TO dump_test`)
	mustExec(ctx, t, pool, `GRANT SELECT ON domains TO dump_test`)
	mustExec(ctx, t, pool, `DELETE FROM erasure_tombstones`)
	erase := func(id, email string) {
		t.Helper()
		mustExec(ctx, t, pool, `INSERT INTO erasure_tombstones (id, subject_email, domain, local_part, erased_at) VALUES ($1, $2, 'example.com', split_part($2, '@', 1), now())`, id, email)
	}
	t.Cleanup(func() {
		for _, q := range []string{`DROP TABLE IF EXISTS dump_test, later_release`, `DROP OWNED BY dump_test`, `DROP ROLE dump_test`, `DELETE FROM erasure_tombstones`} {
			if _, err := pool.Exec(context.Background(), q); err != nil {
				t.Errorf("%s: %v", q, err)
			}
		}
	})
	dir := t.TempDir()
	dump := func(name string) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := mgr.dumpDatabase(ctx, p); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		// \\restrict has a random key in every dump.
		return regexp.MustCompile(`(?m)^\\(un)?restrict .*$`).ReplaceAllString(string(b), "")
	}

	erase("00000000-0000-7000-8000-000000000001", "before@example.com")
	atBackup := dump("backup.sql")

	// After the backup: an update to a later release, and another erasure.
	mustExec(ctx, t, pool, `CREATE TABLE later_release (id int PRIMARY KEY REFERENCES dump_test)`)
	mustExec(ctx, t, pool, `UPDATE schema_migrations SET version = version + 1`)
	erase("00000000-0000-7000-8000-000000000002", "after@example.com")
	// An address that was erased before the backup, given out again, and now erased again.
	var first, second time.Time
	if err := pool.QueryRow(ctx, `UPDATE erasure_tombstones e SET erased_at = now() FROM erasure_tombstones was
		WHERE e.id = was.id AND e.subject_email = 'before@example.com' RETURNING was.erased_at, e.erased_at`).Scan(&first, &second); err != nil {
		t.Fatal(err)
	}
	later := dump("later.sql")

	content, err := os.ReadFile(filepath.Join(dir, "backup.sql"))
	if err != nil {
		t.Fatal(err)
	}
	psql := func() *exec.Cmd {
		cmd := exec.CommandContext(ctx, "psql", "--host", cfg.DBHost, "--port", strconv.Itoa(cfg.DBPort), "--username", cfg.DBUser, "--dbname", cfg.DBName)
		cmd.Env = append(os.Environ(), "PGPASSWORD="+cfg.DBPassword)
		return cmd
	}
	for name, broken := range map[string]io.Reader{
		"cut off halfway":      bytes.NewReader(content[:len(content)/2]),
		"cut off near the end": bytes.NewReader(content[:bytes.LastIndex(content, []byte("-- PostgreSQL database dump complete"))]),
		"an error at the end":  io.MultiReader(bytes.NewReader(content), strings.NewReader("SELECT 1/0;\n")),
		"interrupted halfway":  io.MultiReader(bytes.NewReader(content[:len(content)/2]), iotest.ErrReader(errors.New("cut off"))),
		"interrupted near end": io.MultiReader(bytes.NewReader(content), iotest.ErrReader(errors.New("cut off"))),
	} {
		if err := database.LoadDump(psql(), broken); err == nil {
			t.Errorf("%s: no error", name)
		}
		if got := dump("broken.sql"); got != later {
			t.Errorf("%s: the database has changed", name)
		}
	}

	if err := mgr.restoreDatabase(ctx, filepath.Join(dir, "backup.sql")); err != nil {
		t.Fatal(err)
	}
	var erased []string
	if err := pool.QueryRow(ctx, `SELECT array_agg(subject_email ORDER BY id) FROM erasure_tombstones`).Scan(&erased); err != nil {
		t.Fatal(err)
	}
	if want := []string{"before@example.com", "after@example.com"}; !slices.Equal(erased, want) {
		t.Errorf("erasures %v, want %v", erased, want)
	}
	var at time.Time
	if err := pool.QueryRow(ctx, `SELECT erased_at FROM erasure_tombstones WHERE subject_email = 'before@example.com'`).Scan(&at); err != nil || !at.Equal(second) {
		t.Errorf("erased twice: %v, %v; want the later date %v", at, err, second)
	}
	mustExec(ctx, t, pool, `DELETE FROM erasure_tombstones WHERE subject_email = 'after@example.com'`)
	mustExec(ctx, t, pool, `UPDATE erasure_tombstones SET erased_at = $1`, first)
	if got := dump("restored.sql"); got != atBackup {
		t.Errorf("the restored database is another one:\n%s", firstDifference(atBackup, got))
	}
}

func firstDifference(a, b string) string {
	x, y := strings.Split(a, "\n"), strings.Split(b, "\n")
	for i := range min(len(x), len(y)) {
		if x[i] != y[i] {
			return fmt.Sprintf("line %d\n- %s\n+ %s", i+1, x[i], y[i])
		}
	}
	return fmt.Sprintf("%d lines, then %d", len(x), len(y))
}

// TestDRDrillRealArchive restores a REAL backup archive into an isolated,
// throwaway database and temp dirs — the operator DR drill (P8-H1). It uses
// the exact production restore code (decrypt + psql + tar), only stubbing the
// docker-compose service control, and asserts the result is a working system.
//
// Skipped unless VECTIS_DRILL_ARCHIVE is set. Inputs:
//
//	VECTIS_DRILL_ARCHIVE  path to a .tar.gz[.enc] backup archive
//	VECTIS_DRILL_KEY      backup encryption key (for .enc archives; on this
//	                      deployment that is secrets.api.secret)
//	VECTIS_TEST_PG_*      a THROWAWAY Postgres — restore is destructive to it.
//
// NEVER point VECTIS_TEST_PG_* at production. The target DB needs the app
// roles (vectis_api/postfix/dovecot) pre-created, as a real Scenario-B
// rebuild would via `vectis install`.
func TestDRDrillRealArchive(t *testing.T) {
	archive := os.Getenv("VECTIS_DRILL_ARCHIVE")
	if archive == "" {
		t.Skip("DR drill: set VECTIS_DRILL_ARCHIVE to a backup archive to run")
	}
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelWarn}))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	dbCfg := database.Config{
		Host:     envOr("VECTIS_TEST_PG_HOST", "127.0.0.1"),
		Port:     envOrInt("VECTIS_TEST_PG_PORT", 5432),
		Name:     envOr("VECTIS_TEST_PG_DB", "vectis"),
		User:     envOr("VECTIS_TEST_PG_USER", "postgres"),
		Password: envOr("VECTIS_TEST_PG_PASSWORD", "vectis_dev_super"),
	}
	pool, err := database.NewPool(ctx, dbCfg, logger)
	if err != nil {
		t.Fatalf("connect postgres: %v", err)
	}
	defer pool.Close()
	// Migrate the target first, exactly as a real Scenario-B rebuild does via
	// `vectis install` before restoring: Restore records its own job row in
	// backup_jobs before the DB-restore step recreates the schema, so the
	// table must already exist. The restore's --clean dump then overwrites
	// everything with the backup's contents.
	if err := database.RunMigrations(dbCfg.DSN(), logger); err != nil {
		t.Fatalf("run migrations: %v", err)
	}

	root := t.TempDir()
	cfg := DefaultConfig()
	cfg.BackupDir = filepath.Join(root, "backups")
	// Targets must share the basename of the production source dirs (mail,
	// dkim, vectis) because the archive members carry that top-level name and
	// restore extracts into the target's parent.
	cfg.MailDataDir = filepath.Join(root, "mail")
	cfg.DKIMDir = filepath.Join(root, "dkim")
	cfg.ConfigDir = filepath.Join(root, "vectis")
	cfg.SnapshotDir = filepath.Join(root, "snapshots")
	cfg.DBHost, cfg.DBPort = dbCfg.Host, dbCfg.Port
	cfg.DBName, cfg.DBUser, cfg.DBPassword = dbCfg.Name, dbCfg.User, dbCfg.Password
	cfg.ComposePath = filepath.Join(root, "nonexistent-compose.yml")
	cfg.EncryptionKey = os.Getenv("VECTIS_DRILL_KEY")
	if err := os.MkdirAll(cfg.BackupDir, 0o755); err != nil {
		t.Fatal(err)
	}

	mgr := NewManager(pool, logger, cfg)
	mgr.stopServicesFn = func(context.Context) error { return nil }
	mgr.startServicesFn = func(context.Context) error { return nil }
	mgr.healthCheckFn = func(context.Context) error { return nil }
	// Production restore drives the DB via `docker exec` (Finding B fix); CI has
	// no DB container to exec into, so restore against the TCP test Postgres
	// (connected as the superuser via cfg.DBUser) and skip the DB bounce.
	mgr.restoreDBFn = mgr.restoreDatabase
	mgr.ensureDBUpFn = func(context.Context) error { return nil }
	mgr.mailDirFn = func(context.Context) (string, error) { return cfg.MailDataDir, nil }
	mgr.writeConfigFn = func(context.Context) error { return nil }
	if err := os.Mkdir(cfg.MailDataDir, 0o755); err != nil {
		t.Fatal(err)
	}

	t.Logf("DRILL: restoring %s into throwaway %s@%s:%d", archive, dbCfg.Name, dbCfg.Host, dbCfg.Port)
	if _, err := mgr.Restore(ctx, archive, nil); err != nil {
		t.Fatalf("DRILL FAILED: restore: %v", err)
	}

	// Core tables must be present and queryable; row counts are drill evidence.
	core := []string{
		"domains", "mailboxes", "aliases", "admins", "sessions",
		"audit_log", "orchestrator_history", "api_keys",
	}
	for _, tbl := range core {
		var n int64
		// Identifiers are fixed literals from the slice above, not user input.
		if err := pool.QueryRow(ctx, "SELECT count(*) FROM "+tbl).Scan(&n); err != nil {
			t.Errorf("DRILL: table %q not restored/queryable: %v", tbl, err)
			continue
		}
		t.Logf("DRILL: %-22s %6d rows", tbl, n)
	}

	// A working system has at least one admin.
	var admins int64
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM admins").Scan(&admins); err == nil && admins == 0 {
		t.Error("DRILL: zero admins after restore — not a working system")
	}

	// Files restored.
	t.Logf("DRILL: mail files restored: %d", countFilesUnder(t, cfg.MailDataDir))
	t.Logf("DRILL: dkim files restored: %d", countFilesUnder(t, cfg.DKIMDir))
	if _, err := os.Stat(filepath.Join(cfg.ConfigDir, "config.yaml")); err != nil {
		t.Errorf("DRILL: config.yaml not restored: %v", err)
	}
	// secrets.yaml must never be in a backup.
	if _, err := os.Stat(filepath.Join(cfg.ConfigDir, "secrets.yaml")); !os.IsNotExist(err) {
		t.Errorf("DRILL: secrets.yaml present after restore — must be excluded; err=%v", err)
	}
	t.Log("DRILL: PASS — archive restored to a working system")
}

func countFilesUnder(t *testing.T, dir string) int {
	t.Helper()
	n := 0
	_ = filepath.WalkDir(dir, func(_ string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			n++
		}
		return nil
	})
	return n
}

// --- helpers ---

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func envOrInt(key string, def int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

func mustExec(ctx context.Context, t *testing.T, pool *pgxpool.Pool, sql string, args ...any) {
	t.Helper()
	if _, err := pool.Exec(ctx, sql, args...); err != nil {
		t.Fatalf("exec %q: %v", sql, err)
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func assertFileContains(t *testing.T, path, want string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if !strings.Contains(string(b), want) {
		t.Fatalf("%s does not contain %q; got %q", path, want, string(b))
	}
}
