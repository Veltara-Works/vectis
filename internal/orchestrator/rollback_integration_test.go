//go:build integration

package orchestrator

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Veltara-Works/vectis/internal/database"
	"github.com/Veltara-Works/vectis/internal/types"
)

func testEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// testOrchestrator returns one on the test database. Nothing here may touch a real
// server: the only program that it finds is a docker that notes its arguments in the
// returned file, see fakeDocker.
func testOrchestrator(t *testing.T) (*Orchestrator, string) {
	t.Helper()
	ctx := context.Background()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	calls, _ := fakeDocker(t)
	pgPort, _ := strconv.Atoi(testEnv("VECTIS_TEST_PG_PORT", "5432"))
	dbCfg := database.Config{
		Host: testEnv("VECTIS_TEST_PG_HOST", "127.0.0.1"), Port: pgPort,
		Name: testEnv("VECTIS_TEST_PG_DB", "vectis"), User: testEnv("VECTIS_TEST_PG_USER", "postgres"),
		Password: testEnv("VECTIS_TEST_PG_PASSWORD", "vectis_dev_super"),
	}
	pool, err := database.NewPool(ctx, dbCfg, logger)
	if err != nil {
		t.Skipf("no test database: %v", err)
	}
	t.Cleanup(pool.Close)
	if err := database.RunMigrations(dbCfg.DSN(), logger); err != nil {
		t.Fatal(err)
	}
	vkPort, _ := strconv.Atoi(testEnv("VECTIS_TEST_VK_PORT", "6379"))
	vk, err := database.NewValkeyClient(database.ValkeyConfig{
		Host: testEnv("VECTIS_TEST_VK_HOST", "127.0.0.1"), Port: vkPort,
		Password: testEnv("VECTIS_TEST_VK_PASSWORD", "vectis_dev_valkey"),
	}, logger)
	if err != nil {
		t.Skipf("no test valkey: %v", err)
	}
	t.Cleanup(vk.Close)

	cfg := DefaultConfig()
	cfg.ComposePaths, cfg.GeneratedConfigDir = nil, ""
	return &Orchestrator{
		sm:  &StateMachine{state: StateIdle, db: pool, vk: vk, logger: logger},
		cfg: cfg, db: pool, vk: vk, logger: logger,
		docker: NewDockerManager(cfg, logger), snap: NewSnapshotManager(cfg, logger),
	}, calls
}

type historyRow struct{ action, status, snapshot string }

// addHistory adds rows, oldest first and a second apart.
func addHistory(t *testing.T, o *Orchestrator, started time.Time, rows []historyRow) []string {
	t.Helper()
	var ids []string
	for i, r := range rows {
		id := types.NewUUIDv7()
		ids = append(ids, id)
		if _, err := o.db.Exec(context.Background(), `INSERT INTO orchestrator_history (id, action, status, config_hash, snapshot_path, started_at, completed_at)
			VALUES ($1, $2, $3, '', $4, $5, $5)`, id, r.action, r.status, r.snapshot, started.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	begin := time.Now().UTC()
	t.Cleanup(func() {
		ctx := context.Background()
		_, _ = o.db.Exec(ctx, `DELETE FROM orchestrator_history WHERE id = ANY($1) OR (action = 'rollback' AND started_at BETWEEN $2 AND now())`, ids, begin)
		o.sm.SetState(ctx, StateIdle)
	})
	return ids
}

// testSnapshot writes a snapshot of a database that is this many versions older than
// the test database.
func testSnapshot(t *testing.T, o *Orchestrator, older int) string {
	t.Helper()
	var version int
	if err := o.db.QueryRow(context.Background(), `SELECT version FROM schema_migrations`).Scan(&version); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "pre-update.sql")
	dump := fmt.Sprintf("COPY public.schema_migrations (version, dirty) FROM stdin;\n%d\tf\n\\.\n", version-older)
	if err := os.WriteFile(path, []byte(dump), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func waitForEnd(t *testing.T, o *Orchestrator) *Operation {
	t.Helper()
	for i := 0; i < 500; i++ {
		if op := o.LastOperation(); op != nil && op.EndedAt != nil {
			return op
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no end: %+v", o.LastOperation())
	return nil
}

// A rollback undoes the last update, whatever the history has after it, and says
// at once when there is none.
func TestStartRollback(t *testing.T) {
	o, _ := testOrchestrator(t)
	snapshot := testSnapshot(t, o, 0)
	o.snap.load = func(context.Context, io.Reader) error {
		t.Error("the database went back, although its structure is the same")
		return nil
	}
	type row = historyRow
	update := row{"apply", "completed", snapshot}
	for name, tc := range map[string]struct {
		rows []row // oldest first
		want string
	}{
		"right after the update":       {rows: []row{{"plan", "completed", ""}, update}},
		"planned again since":          {rows: []row{update, {"plan", "completed", ""}}},
		"nothing left to update since": {rows: []row{update, {"plan", "completed", ""}, {"apply", "completed", ""}}},
		"config apply since":           {rows: []row{update, {"recreate", "completed", ""}}},
		"interrupted rollback since":   {rows: []row{update, {"rollback", "failed", ""}}},
		"failed update":                {rows: []row{{"apply", "failed", snapshot}}},
		"failed attempt since":         {rows: []row{update, {"apply", "failed", ""}}},
		"updated again since":          {rows: []row{{"apply", "completed", snapshot + ".older"}, {"rollback", "rolled_back", snapshot + ".older"}, update}},
		"rolled back by hand":          {rows: []row{update, {"rollback", "rolled_back", snapshot}}, want: "rolled back already"},
		"rolled back by itself":        {rows: []row{{"apply", "completed", snapshot + ".older"}, {"apply", "rolled_back", snapshot}}, want: "rolled back already"},
		"snapshot deleted":             {rows: []row{{"apply", "completed", snapshot + ".gone"}}, want: "is gone"},
	} {
		t.Run(name, func(t *testing.T) {
			o.lastOp = nil
			// In the future, so that these are the last rows in any test database.
			addHistory(t, o, time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC), tc.rows)

			err := o.StartRollback("job-1", false)
			if tc.want != "" {
				if !errors.Is(err, ErrNothingToRollBack) || !strings.Contains(err.Error(), tc.want) {
					t.Errorf("got %v, want ErrNothingToRollBack with %q", err, tc.want)
				}
				if o.State() != StateIdle || o.LastOperation() != nil {
					t.Errorf("state %s, operation %+v after a refused rollback", o.State(), o.LastOperation())
				}
				return
			}
			if err != nil {
				t.Fatalf("did not start: %v", err)
			}
			if op := waitForEnd(t, o); op.JobID != "job-1" || op.SnapshotPath != snapshot || op.State != StateIdle || op.Error != "" {
				t.Errorf("operation %+v at the end", op)
			}
		})
	}
}

// If the update changed the structure of the database, a rollback puts the database
// back too, but only once somebody has agreed. The history goes back with it and is
// complete again afterwards.
func TestRollbackRestoresDatabase(t *testing.T) {
	o, calls := testOrchestrator(t)
	ctx := context.Background()
	snapshot := testSnapshot(t, o, 1)
	started := time.Now().UTC().Add(-5 * time.Second).Truncate(time.Microsecond)
	ids := addHistory(t, o, started, []historyRow{{"apply", "completed", snapshot}, {"plan", "completed", ""}})
	var version int
	if err := o.db.QueryRow(ctx, `SELECT version FROM schema_migrations`).Scan(&version); err != nil {
		t.Fatal(err)
	}

	loads := 0
	loadErr := errors.New("disk full")
	o.snap.load = func(_ context.Context, dump io.Reader) error {
		loads++
		want, _ := os.ReadFile(snapshot)
		if got, err := io.ReadAll(dump); err != nil || !bytes.Equal(got, want) {
			t.Errorf("loading %q, %v", got, err)
		}
		if loadErr != nil {
			return loadErr
		}
		// What the two tables had in them during the update.
		for _, sql := range []string{
			`UPDATE schema_migrations SET version = version - 1`,
			`DELETE FROM orchestrator_history WHERE id <> '` + ids[0] + `' AND started_at >= (SELECT started_at FROM orchestrator_history WHERE id = '` + ids[0] + `')`,
			`UPDATE orchestrator_history SET status = 'running', snapshot_path = NULL, completed_at = NULL WHERE id = '` + ids[0] + `'`,
		} {
			if _, err := o.db.Exec(ctx, sql); err != nil {
				t.Error(err)
			}
		}
		return nil
	}
	t.Cleanup(func() { _, _ = o.db.Exec(ctx, `UPDATE schema_migrations SET version = $1`, version) })
	history := func() string {
		t.Helper()
		var rows string
		if err := o.db.QueryRow(ctx, `SELECT string_agg(concat_ws(' ', action, status, snapshot_path = $2, completed_at IS NOT NULL), ', ' ORDER BY started_at)
			FROM orchestrator_history WHERE started_at >= $1`, started, snapshot).Scan(&rows); err != nil {
			t.Fatal(err)
		}
		return rows
	}

	// An automatic rollback doesn't ask, and it doesn't lose the snapshot.
	loadErr = nil
	if err := o.doRollback(ctx, snapshot); err != nil || loads != 1 || history() != "apply completed t t, plan completed f t" {
		t.Errorf("automatic rollback: %v, %d loads, history %s", err, loads, history())
	}
	if _, err := o.db.Exec(ctx, `UPDATE schema_migrations SET version = version + 1`); err != nil {
		t.Fatal(err)
	}
	loads, loadErr = 0, errors.New("disk full")
	_ = os.Remove(calls)

	var ask *DatabaseRestoreError
	if err := o.StartRollback("job-1", false); !errors.As(err, &ask) || !ask.Snapshot.Equal(started) {
		t.Errorf("without consent: %v", err)
	}
	if _, err := os.Stat(calls); err == nil || loads != 0 || o.State() != StateIdle || history() != "apply completed t t, plan completed f t" {
		t.Errorf("something happened without consent: %d loads, state %s, history %s", loads, o.State(), history())
	}

	if err := o.StartRollback("job-2", true); err != nil {
		t.Fatal(err)
	}
	if op := waitForEnd(t, o); op.State != StateFailed || !strings.Contains(op.Error, "the database is unchanged: disk full") {
		t.Errorf("operation %+v after a snapshot that can't be loaded", op)
	}
	if got, _ := os.ReadFile(calls); !strings.Contains(string(got), "up -d --no-deps api") {
		t.Errorf("the services stay down after a snapshot that can't be loaded:\n%s", got)
	}

	loads, loadErr, o.lastOp = 0, nil, nil
	if err := o.StartRollback("job-3", true); err != nil {
		t.Fatal(err)
	}
	if op := waitForEnd(t, o); op.JobID != "job-3" || op.State != StateIdle || op.Error != "" {
		t.Errorf("operation %+v at the end", op)
	}
	if got, want := history(), "apply completed t t, plan completed f t, rollback failed t t, rollback rolled_back t t"; loads != 1 || got != want {
		t.Errorf("%d loads, history %s, want %s", loads, got, want)
	}

	if err := o.StartRollback("job-4", true); !errors.Is(err, ErrNothingToRollBack) || loads != 1 {
		t.Errorf("the same rollback again: %v, %d loads", err, loads)
	}

	// Before v0.1.72 a rollback left the database as it was. Then there is work left.
	if _, err := o.db.Exec(ctx, `UPDATE schema_migrations SET version = $1`, version); err != nil {
		t.Fatal(err)
	}
	if err := o.StartRollback("job-5", true); err != nil {
		t.Fatal(err)
	}
	if op := waitForEnd(t, o); op.JobID != "job-5" || op.State != StateIdle || loads != 2 {
		t.Errorf("operation %+v, %d loads after the rest of a rollback", op, loads)
	}
}

// An update may fail because its time is over. Its rollback has its own time, and so
// has the start of the services if the rollback runs out of time.
func TestRollbackHasItsOwnTime(t *testing.T) {
	o, calls := testOrchestrator(t)
	over, cancel := context.WithCancel(context.Background())
	cancel()
	started := func() bool {
		got, _ := os.ReadFile(calls)
		_ = os.Remove(calls)
		return strings.Contains(string(got), "up -d --no-deps api")
	}

	if err := o.doRollback(over, testSnapshot(t, o, 0)); err != nil || !started() {
		t.Errorf("rollback after the time of the update: %v", err)
	}

	o.cfg.RollbackTimeout = 2 * time.Second
	o.snap.load = func(ctx context.Context, _ io.Reader) error { <-ctx.Done(); return ctx.Err() }
	if err := o.doRollback(over, testSnapshot(t, o, 1)); !errors.Is(err, context.DeadlineExceeded) || strings.Contains(err.Error(), "restart also failed") || !started() {
		t.Errorf("rollback that runs out of time: %v", err)
	}
}

// If an update fails and its rollback does too, somebody can remove the cause and
// roll back again.
func TestRollbackAfterFailedRollback(t *testing.T) {
	o, _ := testOrchestrator(t)
	snapshot := testSnapshot(t, o, 0)
	ids := addHistory(t, o, time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC), []historyRow{{"apply", "running", snapshot}, {"apply", "running", ""}})
	over, cancel := context.WithCancel(context.Background())
	cancel()

	o.lastOp = &Operation{JobID: "update", Type: "apply", SnapshotPath: snapshot}
	o.failApply(over, ids[0], "update", "pull failed and rollback also failed")
	o.lastOp = &Operation{JobID: "next", Type: "apply"}
	o.failApply(over, ids[1], "next", "snapshot failed")

	var rows string
	if err := o.db.QueryRow(context.Background(), `SELECT string_agg(concat_ws(' ', status, snapshot_path = $2, error_message), ', ' ORDER BY started_at)
		FROM orchestrator_history WHERE id = ANY($1)`, ids, snapshot).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if want := "failed t pull failed and rollback also failed, failed f snapshot failed"; rows != want || o.State() != StateFailed {
		t.Errorf("state %s, history %q, want %q", o.State(), rows, want)
	}
	if err := o.StartRollback("job-1", false); err != nil {
		t.Fatal(err)
	}
	if op := waitForEnd(t, o); op.JobID != "job-1" || op.SnapshotPath != snapshot || op.State != StateIdle {
		t.Errorf("operation %+v at the end", op)
	}
}

// A rollback puts back the configs from before the update. Then the previous version
// writes them again, so that a domain that was added since the update stays in them.
// If it can't, the rollback goes on with the old ones.
func TestRollbackWritesConfigs(t *testing.T) {
	o, calls := testOrchestrator(t)
	snapshot := testSnapshot(t, o, 0)
	dir, rendered := t.TempDir(), filepath.Join(filepath.Dir(calls), "rendered")
	compose := filepath.Join(dir, "docker-compose.yml")
	o.cfg.ComposePaths, o.cfg.GeneratedConfigDir, o.cfg.ConfigDirHost = []string{compose}, filepath.Join(dir, "generated"), dir

	const before = "services: {api: {image: 'api:v1'}}"
	writeFiles(t, filepath.Dir(snapshot), map[string]string{
		filepath.Base(composeBackupPathFor(snapshot)):                             before,
		filepath.Base(configBackupDirFor(snapshot)) + "/rspamd/dkim_signing.conf": "v1 a.test",
	})
	writeFiles(t, rendered, map[string]string{"docker-compose.yml": "services: {}", "rspamd/dkim_signing.conf": "v1 a.test later.test"})

	for _, want := range []string{"v1 a.test later.test", "v1 a.test"} {
		_ = os.Remove(calls)
		writeFiles(t, dir, map[string]string{"docker-compose.yml": "services: {api: {image: 'api:v2'}}", "generated/rspamd/dkim_signing.conf": "v2 a.test later.test"})
		if err := o.doRollback(context.Background(), snapshot); err != nil {
			t.Fatal(err)
		}
		if got, err := os.ReadFile(filepath.Join(dir, "generated/rspamd/dkim_signing.conf")); err != nil || string(got) != want {
			t.Errorf("config after the rollback: %q, %v, want %q", got, err, want)
		}
		if got, err := os.ReadFile(compose); err != nil || string(got) != before {
			t.Errorf("compose file after the rollback: %q, %v", got, err)
		}
		got, _ := os.ReadFile(calls)
		generate, up := strings.Index(string(got), " api:v1 config generate "), strings.Index(string(got), "up -d")
		if generate < 0 || up < generate {
			t.Errorf("the previous version did not write its configuration before the containers started:\n%s", got)
		}
		_ = os.RemoveAll(rendered) // the next time it fails
	}
}
