//go:build integration

package webmail

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/Veltara-Works/vectis/internal/database"
	"github.com/Veltara-Works/vectis/internal/orchestrator"
	"github.com/Veltara-Works/vectis/internal/repository"
)

func env(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}

// fake is a webmail with the accounts of a few addresses.
type fake struct {
	created map[string]time.Time
	down    bool
	refuse  string // the answer for this address is always an error
	off     bool
}

func (f *fake) ask(_ context.Context, req orchestrator.WebmailRequest) (orchestrator.WebmailAccount, error) {
	if f.down {
		return orchestrator.WebmailAccount{}, errors.New("no answer")
	}
	if f.refuse == req.Address {
		return orchestrator.WebmailAccount{}, fmt.Errorf("webmail account: %w", &orchestrator.APIError{Status: 503})
	}
	if f.off {
		return orchestrator.WebmailAccount{Off: true}, nil
	}
	created, found := f.created[req.Address]
	if req.Action == orchestrator.WebmailRemove && found {
		if req.Before != 0 && created.Unix() > req.Before {
			return orchestrator.WebmailAccount{}, nil
		}
		delete(f.created, req.Address)
	}
	return orchestrator.WebmailAccount{Found: found}, nil
}

func TestWebmailDataThatHasToWait(t *testing.T) {
	ctx := context.Background()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	port, _ := strconv.Atoi(env("VECTIS_TEST_PG_PORT", "5432"))
	cfg := database.Config{
		Host: env("VECTIS_TEST_PG_HOST", "127.0.0.1"), Port: port, Name: env("VECTIS_TEST_PG_DB", "vectis"),
		User: env("VECTIS_TEST_PG_USER", "postgres"), Password: env("VECTIS_TEST_PG_PASSWORD", "vectis_dev_super"),
	}
	pool, err := database.NewPool(ctx, cfg, logger)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err := database.RunMigrations(cfg.DSN(), logger); err != nil {
		t.Fatal(err)
	}

	bob := fmt.Sprintf("bob-%d@example.com", time.Now().UnixNano())
	purges := repository.NewWebmailPurgeRepo(pool)
	t.Cleanup(func() { _ = purges.Drop(ctx, bob) })
	long := time.Now().Add(-time.Hour)
	f := &fake{created: map[string]time.Time{}}
	a := &Accounts{Ask: f.ask, Purges: purges}
	waiting := func() bool {
		t.Helper()
		list, err := purges.List(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range list {
			if p.Address == bob {
				return true
			}
		}
		return false
	}
	run := func() {
		t.Helper()
		if err := a.RunList(ctx, logger); err != nil {
			t.Fatal(err)
		}
	}
	there := func() bool { _, ok := f.created[bob]; return ok }

	f.created[bob] = long
	if r, err := a.Remove(ctx, bob); err != nil || !r.Found || r.Later || r.Note() != "" || waiting() || there() {
		t.Errorf("webmail answers: got %+v %v, waiting %v, there %v", r, err, waiting(), there())
	}

	f.created[bob], f.down = long, true
	if r, err := a.Remove(ctx, bob); err != nil || !r.Later || r.Off || r.Cause == nil || r.Note() == "" || !waiting() {
		t.Errorf("no answer: got %+v %v, waiting %v", r, err, waiting())
	}
	if _, err := a.Left(ctx, bob); err == nil {
		t.Error("no answer: a new mailbox would be created without knowing")
	}
	if run(); !waiting() {
		t.Error("no answer: taken off the list although nothing was deleted")
	}
	f.down = false
	if run(); waiting() || there() {
		t.Errorf("webmail is back: waiting %v, there %v", waiting(), there())
	}

	// The same person gets the address again and wants to keep it all.
	f.created[bob], f.down = long, true
	_, _ = a.Remove(ctx, bob)
	if err := a.Keep(ctx, bob); err != nil {
		t.Fatal(err)
	}
	f.down = false
	if run(); !there() {
		t.Error("keep: the data is deleted all the same")
	}

	// Switched off: nobody can look, so a new mailbox makes sure nothing old comes back.
	f.off = true
	if r, err := a.Remove(ctx, bob); err != nil || !r.Later || !r.Off {
		t.Errorf("switched off: got %+v %v", r, err)
	}
	_ = a.Keep(ctx, bob)
	if left, err := a.Left(ctx, bob); err != nil || left || !waiting() {
		t.Errorf("switched off: got %v %v, waiting %v", left, err, waiting())
	}
	if acc, err := a.Export(ctx, bob); err != nil || !acc.Off {
		t.Errorf("export while switched off: got %+v %v", acc, err)
	}
	if run(); !waiting() {
		t.Error("switched off: taken off the list although nothing was deleted")
	}
	// Somebody signed in since: what is theirs stays.
	f.off, f.created[bob] = false, time.Now().Add(time.Minute)
	if run(); waiting() || !there() {
		t.Errorf("newer account: waiting %v, there %v", waiting(), there())
	}

	// After an erasure nobody can keep the data.
	f.created[bob], f.down = long, true
	if r, err := a.Erase(ctx, bob); err != nil || !r.Later {
		t.Errorf("erase: got %+v %v", r, err)
	}
	_, _ = a.Remove(ctx, bob) // doesn't make it an ordinary entry
	if err := a.Keep(ctx, bob); err != nil || !waiting() {
		t.Errorf("keep after an erasure: %v, waiting %v", err, waiting())
	}
	// An address that always fails doesn't hold up the others.
	bad := "a-" + bob
	t.Cleanup(func() { _ = purges.Drop(ctx, bad) })
	_, _ = a.Remove(ctx, bad)
	_, _ = a.Remove(ctx, bob)
	f.down, f.refuse = false, bad
	if run(); waiting() || there() {
		t.Errorf("behind a failing address: waiting %v, there %v", waiting(), there())
	}

	// A renewed entry isn't taken off by a run that read the old one.
	if err := purges.Add(ctx, bob, false); err != nil {
		t.Fatal(err)
	}
	list, _ := purges.List(ctx)
	if err := purges.Add(ctx, bob, false); err != nil {
		t.Fatal(err)
	}
	for _, p := range list {
		if p.Address == bob {
			_ = purges.Done(ctx, p)
		}
	}
	if !waiting() {
		t.Error("a renewed entry was taken off")
	}
}
