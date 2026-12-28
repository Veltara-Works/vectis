//go:build integration

package orchestrator

import (
	"context"
	"errors"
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

// A rollback undoes the last update, whatever the history has after it, and says
// at once when there is none.
func TestStartRollback(t *testing.T) {
	t.Setenv("PATH", t.TempDir()) // no docker and no psql: nothing here may touch a real server
	ctx := context.Background()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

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
	defer pool.Close()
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
	defer vk.Close()

	dir := t.TempDir()
	snapshot := filepath.Join(dir, "pre-update.sql")
	if err := os.WriteFile(snapshot, []byte("SELECT 1;\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	type row struct{ action, status, snapshot string }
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
		"update that changed nothing":  {rows: []row{update, {"apply", "failed", ""}}, want: "before it changed anything"},
		"snapshot deleted":             {rows: []row{{"apply", "completed", filepath.Join(dir, "gone.sql")}}, want: "is gone"},
	} {
		t.Run(name, func(t *testing.T) {
			// In the future, so that these are the last rows in any test database.
			started := time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)
			var ids []string
			for i, r := range tc.rows {
				id := types.NewUUIDv7()
				ids = append(ids, id)
				if _, err := pool.Exec(ctx, `INSERT INTO orchestrator_history (id, action, status, config_hash, snapshot_path, started_at, completed_at)
					VALUES ($1, $2, $3, '', $4, $5, $5)`, id, r.action, r.status, r.snapshot, started.Add(time.Duration(i)*time.Minute)); err != nil {
					t.Fatal(err)
				}
			}
			begin := time.Now().UTC()
			sm := &StateMachine{state: StateIdle, db: pool, vk: vk, logger: logger}
			cfg := DefaultConfig()
			o := &Orchestrator{sm: sm, cfg: cfg, db: pool, vk: vk, logger: logger,
				docker: NewDockerManager(cfg, logger), snap: NewSnapshotManager(cfg, logger)}
			t.Cleanup(func() {
				_, _ = pool.Exec(ctx, `DELETE FROM orchestrator_history WHERE id = ANY($1) OR (action = 'rollback' AND started_at BETWEEN $2 AND now())`, ids, begin)
				sm.SetState(ctx, StateIdle)
			})

			err := o.StartRollback("job-1")
			if tc.want != "" {
				if !errors.Is(err, ErrNothingToRollBack) || !strings.Contains(err.Error(), tc.want) {
					t.Errorf("got %v, want ErrNothingToRollBack with %q", err, tc.want)
				}
				if sm.State() != StateIdle || o.LastOperation() != nil {
					t.Errorf("state %s, operation %+v after a refused rollback", sm.State(), o.LastOperation())
				}
				return
			}
			if err != nil {
				t.Fatalf("did not start: %v", err)
			}
			op := o.LastOperation()
			if op == nil || op.JobID != "job-1" || op.SnapshotPath != snapshot {
				t.Fatalf("operation %+v once started", op)
			}
			// Without docker the rollback ends right away, and the status says why.
			for i := 0; i < 200 && op.EndedAt == nil; i++ {
				time.Sleep(10 * time.Millisecond)
				op = o.LastOperation()
			}
			if op.EndedAt == nil || op.State != StateFailed || !strings.Contains(op.Error, "docker") {
				t.Errorf("operation %+v at the end", op)
			}
		})
	}
}
