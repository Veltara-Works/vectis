//go:build integration

package database

import (
	"context"
	"io"
	"log/slog"
	"os"
	"testing"
	"time"

	"github.com/Veltara-Works/vectis/internal/types"
)

// TestMigration029 runs the clean-up of the stored Starter mailbox cap on rows
// that look like the ones older versions left behind.
func TestMigration029(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	env := func(k, d string) string {
		if v := os.Getenv(k); v != "" {
			return v
		}
		return d
	}
	cfg := Config{Host: env("VECTIS_TEST_PG_HOST", "127.0.0.1"), Port: 5432, Name: env("VECTIS_TEST_PG_DB", "vectis"),
		User: env("VECTIS_TEST_PG_USER", "postgres"), Password: env("VECTIS_TEST_PG_PASSWORD", "vectis_dev_super")}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	if err := RunMigrations(cfg.DSN(), logger); err != nil {
		t.Fatal(err)
	}
	pool, err := NewPool(ctx, cfg, logger)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	sql, err := migrationsFS.ReadFile("migrations/000029_lift_stored_starter_mailbox_cap.up.sql")
	if err != nil {
		t.Fatal(err)
	}

	// Everything happens in one transaction that is never committed.
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	const day = 24 * time.Hour
	now := time.Now().UTC()
	audit := func(domainID *string, action, details string, at time.Time) {
		t.Helper()
		exec(`INSERT INTO audit_log (id, action, resource_type, resource_id, details, created_at) VALUES ($1, $2, 'domain', $3, $4, $5)`,
			types.NewUUIDv7(), action, domainID, details, at)
	}
	// The log starts 90 days ago, as after pruning with the default setting.
	exec(`DELETE FROM audit_log WHERE created_at < $1`, now.Add(-90*day))
	audit(nil, "auth.login", `{}`, now.Add(-90*day))

	type entry struct{ action, details string }
	created := entry{"domain.create", `{"name":"x"}`}
	limit := func(n int) *int { return &n }
	cases := []struct {
		name   string
		stored *int
		age    time.Duration
		log    []entry
		want   *int
	}{
		// A 25 given when creating the domain through the API looks the same.
		{"created on Starter", limit(25), 10 * day, []entry{created}, nil},
		{"created on Starter, sends mail", limit(25), 10 * day, []entry{created, {"mail.send", `{"message_id":"<a@x>"}`}}, nil},
		{"created on Starter, something else changed", limit(25), 10 * day, []entry{created, {"domain.update", `{"active":true}`}}, nil},
		{"created before the log begins", limit(25), 200 * day, nil, nil},
		{"limit chosen in an update", limit(25), 10 * day, []entry{created, {"domain.update", `{"max_mailboxes":25}`}}, limit(25)},
		{"limit chosen on the command line", limit(25), 10 * day, nil, limit(25)},
		{"another limit", limit(50), 10 * day, []entry{created}, limit(50)},
		{"no limit", nil, 10 * day, []entry{created}, nil},
	}
	ids := make([]string, len(cases))
	for i, tc := range cases {
		ids[i] = types.NewUUIDv7()
		at := now.Add(-tc.age)
		exec(`INSERT INTO domains (id, name, max_mailboxes, created_at, updated_at) VALUES ($1, $2, $3, $4, $4)`,
			ids[i], ids[i]+".example.com", tc.stored, at)
		for _, e := range tc.log {
			audit(&ids[i], e.action, e.details, at.Add(time.Second))
		}
	}

	exec(string(sql))

	for i, tc := range cases {
		var got *int
		var traced int
		if err := tx.QueryRow(ctx, `SELECT max_mailboxes, (SELECT COUNT(*) FROM audit_log a WHERE a.resource_id = d.id
			AND a.action = 'domain.update' AND a.admin_id IS NULL AND a.details->>'migration' = '000029')
			FROM domains d WHERE id = $1`, ids[i]).Scan(&got, &traced); err != nil {
			t.Fatal(err)
		}
		if (got == nil) != (tc.want == nil) || got != nil && *got != *tc.want {
			t.Errorf("%s: max_mailboxes = %v, want %v", tc.name, show(got), show(tc.want))
		}
		wantTraced := 0
		if tc.stored != nil && tc.want == nil {
			wantTraced = 1
		}
		if traced != wantTraced {
			t.Errorf("%s: %d audit entries for the change, want %d", tc.name, traced, wantTraced)
		}
	}
}

func show(n *int) any {
	if n == nil {
		return "NULL"
	}
	return *n
}
