//go:build integration

package api

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"testing"
	"time"

	"github.com/Veltara-Works/vectis/internal/database"
	"github.com/Veltara-Works/vectis/internal/repository"
)

func TestPolicySenderAllowed(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	env := func(k, d string) string {
		if v := os.Getenv(k); v != "" {
			return v
		}
		return d
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	db := database.Config{Host: env("VECTIS_TEST_PG_HOST", "127.0.0.1"), Port: 5432, Name: env("VECTIS_TEST_PG_DB", "vectis"),
		User: env("VECTIS_TEST_PG_USER", "postgres"), Password: env("VECTIS_TEST_PG_PASSWORD", "vectis_dev_super")}
	pool, err := database.NewPool(ctx, db, logger)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close) // not defer: the cleanups below still need it
	if err := database.RunMigrations(db.DSN(), logger); err != nil {
		t.Fatal(err)
	}
	s := &Server{logger: logger, domains: repository.NewDomainRepo(pool), mailboxes: repository.NewMailboxRepo(pool),
		aliases: repository.NewAliasRepo(pool), abuseEvents: repository.NewAbuseRepo(pool)}
	b := policyBackend{s: s}

	n := time.Now().UnixNano()
	mkDomain := func(name string) string {
		d, err := s.domains.Create(ctx, repository.DomainCreate{Name: name})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			for _, tbl := range []string{"aliases", "mailboxes"} {
				if _, err := pool.Exec(context.Background(), "DELETE FROM "+tbl+" WHERE domain_id = $1", d.ID); err != nil {
					t.Error(err)
				}
			}
			if _, err := pool.Exec(context.Background(), "DELETE FROM domains WHERE id = $1", d.ID); err != nil {
				t.Error(err)
			}
		})
		return d.ID
	}
	one, two := fmt.Sprintf("one-%d.example.com", n), fmt.Sprintf("two-%d.example.com", n)
	oneID, twoID := mkDomain(one), mkDomain(two)
	for _, m := range []string{"bob", "ceo"} {
		if _, err := s.mailboxes.Create(ctx, repository.MailboxCreate{DomainID: oneID, LocalPart: m, PasswordHash: "x"}); err != nil {
			t.Fatal(err)
		}
	}
	bob, ceo := "bob@"+one, "ceo@"+one
	mkAlias := func(domainID, src, dest string) *repository.Alias {
		a, err := s.aliases.Create(ctx, repository.AliasCreate{DomainID: domainID, SourceLocalPart: src, Destination: dest})
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	mkAlias(oneID, "sales", ceo+", "+bob)
	mkAlias(oneID, "board", ceo)
	mkAlias(twoID, "", bob) // catch-all on another domain
	mkAlias(twoID, "legal", ceo)
	off := mkAlias(oneID, "old", bob)
	inactive := false
	if _, err := s.aliases.Update(ctx, off.ID, repository.AliasUpdate{Active: &inactive}); err != nil {
		t.Fatal(err)
	}

	for sender, want := range map[string]bool{
		bob:                      true,
		"SALES@" + one:           true,  // shared alias
		"board@" + one:           false, // someone else's alias
		ceo:                      false, // someone else's mailbox
		"nobody@" + one:          false,
		"old@" + one:             false, // switched off
		"anything@" + two:        true,  // catch-all
		"legal@" + two:           false, // a named alias beats the catch-all
		"bob@unhosted.example":   false,
		"not-an-address":         false,
		"bob@" + one + "@" + two: false,
	} {
		got, err := b.SenderAllowed(ctx, bob, sender)
		if err != nil || got != want {
			t.Errorf("SenderAllowed(bob, %s) = %v, %v; want %v", sender, got, err, want)
		}
	}

	mb, err := s.mailboxes.GetByEmail(ctx, oneID, "bob")
	if err != nil {
		t.Fatal(err)
	}
	b.SenderMismatch(ctx, mb.ID, oneID, bob, ceo, false)
	var count int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM abuse_events WHERE mailbox_id = $1 AND event_type = 'sender_mismatch' AND severity = 'info'`, mb.ID).Scan(&count); err != nil || count != 1 {
		t.Errorf("recorded %d events, %v; want 1", count, err)
	}
}
