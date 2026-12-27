//go:build integration

package engine

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Veltara-Works/vectis/internal/database"
)

// A catch-all alias must only get mail for addresses that don't exist. Runs the
// real queries of Postfix's two alias maps against Postgres.
func TestCatchAll_LeavesExistingAddressesAlone(t *testing.T) {
	ctx := context.Background()
	cfg := database.Config{Host: "127.0.0.1", Port: 5432, Name: "vectis", User: "postgres", Password: "vectis_dev_super"}
	if h := os.Getenv("VECTIS_TEST_PG_HOST"); h != "" {
		cfg.Host = h
	}
	logger := slog.New(slog.DiscardHandler)
	db, err := database.NewPool(ctx, cfg, logger)
	if err != nil {
		t.Skipf("no Postgres: %v", err)
	}
	defer db.Close()
	if err := database.RunMigrations(cfg.DSN(), logger); err != nil {
		t.Fatal(err)
	}
	tx, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx) // leaves nothing behind

	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	with := fmt.Sprintf("with-%d.test", time.Now().UnixNano())
	without := "no-" + with
	for _, d := range []string{with, without} {
		exec(`INSERT INTO domains (id, name) VALUES (gen_random_uuid(), $1)`, d)
		for _, box := range []string{"alice", "everything", "left"} {
			exec(`INSERT INTO mailboxes (id, domain_id, local_part, password_hash, active)
			      SELECT gen_random_uuid(), id, $2, 'x', $3 FROM domains WHERE name = $1`, d, box, box != "left")
		}
	}
	alias := `INSERT INTO aliases (id, domain_id, source_local_part, destination)
	          SELECT gen_random_uuid(), id, $2, $3 FROM domains WHERE name = $1`
	exec(alias, with, "info", "alice@"+with)
	exec(alias, with, "", "everything@"+with)

	var maps []string
	for _, f := range []string{"aliases", "catchall"} { // the order in main.cf
		b, err := templatesFS.ReadFile("templates/postfix/pgsql_virtual_" + f + ".cf.tmpl")
		if err != nil {
			t.Fatal(err)
		}
		_, q, ok := strings.Cut(string(b), "\nquery = ")
		if !ok {
			t.Fatalf("%s: no query", f)
		}
		maps = append(maps, strings.TrimSpace(q))
	}
	// Like Postfix: ask each map in turn, then look up the result again until
	// it maps to itself or to nothing.
	resolve := func(addr string) string {
		t.Helper()
		for range 5 {
			user, domain, _ := strings.Cut(addr, "@")
			next := addr
			for _, q := range maps {
				err := tx.QueryRow(ctx, strings.NewReplacer("%s", addr, "%u", user, "%d", domain).Replace(q)).Scan(&next)
				if err == nil {
					break
				}
				if !errors.Is(err, pgx.ErrNoRows) {
					t.Fatalf("%s: %v", addr, err)
				}
			}
			if next == addr {
				return addr
			}
			addr = next
		}
		t.Fatalf("%s: endless loop", addr)
		return ""
	}

	for _, c := range []struct{ to, want string }{
		{"alice@" + with, "alice@" + with},
		{"info@" + with, "alice@" + with}, // alias to an existing mailbox
		{"everything@" + with, "everything@" + with},
		{"nobody@" + with, "everything@" + with},
		{"left@" + with, "everything@" + with}, // deactivated mailbox
		{"alice@" + without, "alice@" + without},
		{"nobody@" + without, "nobody@" + without},
	} {
		if got := resolve(c.to); got != c.want {
			t.Errorf("mail to %s goes to %s, want %s", c.to, got, c.want)
		}
	}
}
