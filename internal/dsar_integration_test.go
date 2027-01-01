//go:build integration

package internal_test

// Integration test for the DSAR engine (export + erasure + tombstone
// reconcile). Lives in internal/ so CI's `go test -tags integration ./internal/`
// runs it against the CI Postgres. Mail bodies are exercised against a real
// on-disk Maildir created under t.TempDir(), which the service treats exactly
// as it treats the api container's mail-data mount.

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Veltara-Works/vectis/internal/database"
	"github.com/Veltara-Works/vectis/internal/dsar"
	"github.com/Veltara-Works/vectis/internal/orchestrator"
	"github.com/Veltara-Works/vectis/internal/repository"
	"github.com/Veltara-Works/vectis/internal/types"
	"github.com/Veltara-Works/vectis/internal/webmail"
)

func TestDSARExportEraseReconcile(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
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
	if err := database.RunMigrations(dbCfg.DSN(), logger); err != nil {
		t.Fatalf("run migrations: %v", err)
	}

	const domainName = "dsar-test.example"
	const localPart = "alice"
	subject := localPart + "@" + domainName

	domains := repository.NewDomainRepo(pool)
	mailboxes := repository.NewMailboxRepo(pool)
	aliases := repository.NewAliasRepo(pool)
	admins := repository.NewAdminRepo(pool)
	messages := repository.NewMessageRepo(pool)
	audit := repository.NewAuditRepo(pool)
	tombstones := repository.NewErasureTombstoneRepo(pool)

	// Clean any leftovers from a prior aborted run (deterministic re-runs).
	_, _ = pool.Exec(ctx, `DELETE FROM erasure_tombstones WHERE subject_email = $1`, subject)
	if old, _ := domains.GetByName(ctx, domainName); old != nil {
		_, _ = pool.Exec(ctx, `DELETE FROM messages WHERE domain_id = $1`, old.ID)
		_, _ = pool.Exec(ctx, `DELETE FROM aliases WHERE domain_id = $1`, old.ID)
		_, _ = pool.Exec(ctx, `DELETE FROM mailboxes WHERE domain_id = $1`, old.ID)
		_, _ = domains.Delete(ctx, old.ID)
	}

	dom, err := domains.Create(ctx, repository.DomainCreate{Name: domainName})
	if err != nil {
		t.Fatalf("create domain: %v", err)
	}
	defer func() {
		bg := context.Background()
		_, _ = pool.Exec(bg, `DELETE FROM erasure_tombstones WHERE subject_email = $1`, subject)
		_, _ = pool.Exec(bg, `DELETE FROM messages WHERE domain_id = $1`, dom.ID)
		_, _ = pool.Exec(bg, `DELETE FROM aliases WHERE domain_id = $1`, dom.ID)
		_, _ = pool.Exec(bg, `DELETE FROM mailboxes WHERE domain_id = $1`, dom.ID)
		_, _ = pool.Exec(bg, `DELETE FROM audit_log WHERE details->>'subject' = $1`, subject)
		_, _ = domains.Delete(bg, dom.ID)
	}()

	if _, err := mailboxes.Create(ctx, repository.MailboxCreate{
		DomainID: dom.ID, LocalPart: localPart, PasswordHash: "x",
	}); err != nil {
		t.Fatalf("create mailbox: %v", err)
	}

	if _, err := aliases.Create(ctx, repository.AliasCreate{
		DomainID: dom.ID, SourceLocalPart: "alias-of-alice", Destination: subject,
	}); err != nil {
		t.Fatalf("create alias: %v", err)
	}

	// Mirror production message shapes (see handle_inbound.go / handle_send.go):
	// inbound rows are stored with mailbox_id NULL and the subject only in
	// recipients, so the DSAR filter must match on recipients, not mailbox_id.
	mkMsg := func(sender string, recipients []string, dir string, at time.Time) {
		m := &repository.Message{
			DomainID:   dom.ID,
			MailboxID:  nil, // inbound never sets it; outbound here exercises the same path
			MessageID:  "<" + types.NewUUIDv7() + "@" + domainName + ">",
			Direction:  dir,
			Sender:     sender,
			Recipients: recipients,
			Status:     "received",
			CreatedAt:  at.UTC(),
		}
		if err := messages.Create(ctx, m); err != nil {
			t.Fatalf("create message: %v", err)
		}
	}
	mkMsg("outsider@other.example", []string{subject}, "inbound", time.Now())  // matched via recipients (mailbox_id NULL)
	mkMsg(subject, []string{"outsider@other.example"}, "outbound", time.Now()) // matched via sender

	// The mailbox's folder on disk: two stored messages, and a filter rule.
	mailRoot := t.TempDir()
	userDir := filepath.Join(mailRoot, domainName, localPart)
	write := func(name, body string) {
		t.Helper()
		path := filepath.Join(userDir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	writeMail := func(sub, name, body string) {
		t.Helper()
		write(filepath.Join("Maildir", sub, name), body)
	}
	const rule = `redirect "alice-private@other.example";`
	write("sieve/rules.sieve", rule)
	writeMail("cur", "1700000000.M1.host", "Subject: hello\r\n\r\nstored body one\r\n")
	writeMail("new", "1700000001.M2.host", "Subject: world\r\n\r\nstored body two\r\n")

	writeMail(".Sent/cur", "1700000002.M3.host:2,S", "Subject: sent\r\n\r\nsent body\r\n")
	writeMail(".Archive.2026/new", "1700000003.M4.host", "Subject: kept\r\n\r\nkept body\r\n")

	svc := dsar.NewService(domains, mailboxes, aliases, admins, messages, audit, tombstones, mailRoot, logger)

	address := localPart + "@" + dom.Name
	var asked []string
	webmailDown := true
	svc.Webmail = &webmail.Accounts{
		Purges: repository.NewWebmailPurgeRepo(pool),
		Ask: func(_ context.Context, req orchestrator.WebmailRequest) (orchestrator.WebmailAccount, error) {
			if webmailDown {
				return orchestrator.WebmailAccount{}, errors.New("no answer")
			}
			asked = append(asked, string(req.Action)+" "+req.Address)
			acc := orchestrator.WebmailAccount{Found: true}
			if req.Action == orchestrator.WebmailExport {
				acc.Data = []byte(`{"accounts":[{"contacts":[{"name":"Ann"}]}]}`)
			}
			return acc, nil
		},
	}
	defer func() { _ = svc.Webmail.Purges.Drop(ctx, address) }()

	// --- Export ---
	var buf bytes.Buffer
	if _, err := svc.Export(ctx, subject, nil, &buf); !errors.Is(err, dsar.ErrWebmailUnavailable) || buf.Len() != 0 {
		t.Errorf("export without an answer from the webmail: got %v and %d bytes, want an error and nothing", err, buf.Len())
	}
	webmailDown = false
	sum, err := svc.Export(ctx, subject, nil, &buf)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	if sum.Messages != 2 {
		t.Errorf("export message metadata count = %d, want 2", sum.Messages)
	}
	if sum.MailFiles != 4 {
		t.Errorf("export mail files = %d, want 4", sum.MailFiles)
	}
	if !sum.Webmail || len(asked) != 1 || asked[0] != "export "+address {
		t.Errorf("export webmail data = %v, asked %q", sum.Webmail, asked)
	}
	if sum.Aliases != 1 {
		t.Errorf("export aliases = %d, want 1", sum.Aliases)
	}

	zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatalf("read export zip: %v", err)
	}
	want := map[string]bool{
		"account.json":                        false,
		"webmail.json":                        false,
		"filters/rules.sieve":                 false,
		"messages/cur/1700000000.M1.host.eml": false,
		"messages/new/1700000001.M2.host.eml": false,

		"messages/Sent/cur/1700000002.M3.host:2,S.eml":     false,
		"messages/Archive.2026/new/1700000003.M4.host.eml": false,
	}
	for _, f := range zr.File {
		if _, ok := want[f.Name]; ok {
			want[f.Name] = true
		}
		if f.Name == "webmail.json" {
			rc, _ := f.Open()
			b, _ := io.ReadAll(rc)
			rc.Close()
			if !bytes.Contains(b, []byte(`"Ann"`)) {
				t.Errorf("exported webmail data: %s", b)
			}
		}
		if f.Name == "messages/cur/1700000000.M1.host.eml" {
			rc, _ := f.Open()
			b, _ := io.ReadAll(rc)
			rc.Close()
			if !bytes.Contains(b, []byte("stored body one")) {
				t.Errorf("exported mail body mismatch: %q", b)
			}
		}
	}
	for name, found := range want {
		if !found {
			t.Errorf("export zip missing entry %q", name)
		}
	}

	// --- Erase, while the webmail doesn't answer: its part follows by itself ---
	webmailDown = true
	res, err := svc.Erase(ctx, subject, nil)
	if err != nil {
		t.Fatalf("erase: %v", err)
	}
	if res.MessageMetadata != 2 || res.Aliases != 1 || !res.MailboxDeleted || !res.MaildirRemoved {
		t.Fatalf("unexpected erase result: %+v", res)
	}
	if res.WebmailRemoved || !res.WebmailPending {
		t.Errorf("webmail data: removed %v, pending %v, want pending", res.WebmailRemoved, res.WebmailPending)
	}
	webmailDown, asked = false, nil
	if err := svc.Webmail.RunList(ctx, logger); err != nil || !slices.Contains(asked, "remove "+address) {
		t.Errorf("webmail data afterwards: asked %q, %v", asked, err)
	}
	if res.TombstoneID == "" {
		t.Fatal("erase did not record a tombstone")
	}
	if mb2, _ := mailboxes.GetByEmail(ctx, dom.ID, localPart); mb2 != nil {
		t.Error("mailbox should be gone after erase")
	}
	if _, statErr := os.Stat(userDir); !os.IsNotExist(statErr) {
		t.Error("mail and filter rules should be removed after erase")
	}
	var msgCount int
	pool.QueryRow(ctx, `SELECT count(*) FROM messages WHERE domain_id = $1`, dom.ID).Scan(&msgCount)
	if msgCount != 0 {
		t.Errorf("messages should be purged, %d remain", msgCount)
	}
	if tomb, _ := tombstones.GetBySubject(ctx, subject); tomb == nil {
		t.Error("tombstone should exist after erase")
	}

	// --- A restore brings everything back, with its old dates ---
	before := time.Now().Add(-24 * time.Hour)
	if _, err := mailboxes.Create(ctx, repository.MailboxCreate{
		DomainID: dom.ID, LocalPart: localPart, PasswordHash: "x",
	}); err != nil {
		t.Fatalf("re-create mailbox (restore sim): %v", err)
	}
	if _, err := aliases.Create(ctx, repository.AliasCreate{
		DomainID: dom.ID, SourceLocalPart: "alias-of-alice", Destination: subject,
	}); err != nil {
		t.Fatalf("re-create alias (restore sim): %v", err)
	}
	for _, table := range []string{"mailboxes", "aliases"} {
		if _, err := pool.Exec(ctx, `UPDATE `+table+` SET created_at = $1, updated_at = $1 WHERE domain_id = $2`, before, dom.ID); err != nil {
			t.Fatal(err)
		}
	}
	mkMsg("outsider@other.example", []string{subject}, "inbound", before) // inbound shape: mailbox_id NULL
	writeMail("new", "1700000002.M3.host", "Subject: resurrected\r\n\r\nshould be purged\r\n")
	write("sieve/rules.sieve", rule)

	count := func(query string, args ...any) (n int) {
		t.Helper()
		if err := pool.QueryRow(ctx, query, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	left := func(table string) int {
		t.Helper()
		return count(`SELECT count(*) FROM `+table+` WHERE domain_id = $1`, dom.ID)
	}
	rsum, err := svc.ReconcileTombstones(ctx)
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if rsum.Resurrected < 1 {
		t.Errorf("reconcile should have re-applied at least one erasure, got %+v", rsum)
	}
	if m, a, r := left("mailboxes"), left("aliases"), left("messages"); m+a+r != 0 {
		t.Errorf("after the restore %d mailboxes, %d aliases, %d messages stay; want none", m, a, r)
	}
	if _, statErr := os.Stat(userDir); !os.IsNotExist(statErr) {
		t.Error("reconcile should have re-removed the resurrected mail and filter rules")
	}
	if tomb, _ := tombstones.GetBySubject(ctx, subject); tomb == nil || tomb.ReconcileRuns < 1 {
		t.Errorf("tombstone reconcile_runs should have incremented: %+v", tomb)
	}

	// --- Somebody else gets the address ---
	owner, err := mailboxes.Create(ctx, repository.MailboxCreate{DomainID: dom.ID, LocalPart: localPart, PasswordHash: "y"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := aliases.Create(ctx, repository.AliasCreate{DomainID: dom.ID, SourceLocalPart: "team", Destination: subject}); err != nil {
		t.Fatal(err)
	}
	// This one is older than the erasure, but used to lead somewhere else.
	redirected, err := aliases.Create(ctx, repository.AliasCreate{DomainID: dom.ID, SourceLocalPart: "sales", Destination: "bob@" + domainName})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE aliases SET created_at = $1, updated_at = $1 WHERE id = $2`, before, redirected.ID); err != nil {
		t.Fatal(err)
	}
	to := subject
	if _, err := aliases.Update(ctx, redirected.ID, repository.AliasUpdate{Destination: &to}); err != nil {
		t.Fatal(err)
	}
	mkMsg("outsider@other.example", []string{subject}, "inbound", time.Now())
	mkMsg("outsider@other.example", []string{subject}, "inbound", before) // came back with a restore
	writeMail("new", "1900000000.M4.host", "Subject: for the new owner\r\n\r\nhello\r\n")
	write("sieve/rules.sieve", "keep;")
	for range 2 { // every start
		if _, err := svc.ReconcileTombstones(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if mb, err := mailboxes.GetByEmail(ctx, dom.ID, localPart); err != nil || mb == nil || mb.ID != owner.ID {
		t.Errorf("the new owner's mailbox: %+v, %v; want it untouched", mb, err)
	}
	if a, r := left("aliases"), left("messages"); a != 2 || r != 1 {
		t.Errorf("%d aliases, %d messages; want 2 and 1, only what is newer than the erasure", a, r)
	}
	for _, name := range []string{"Maildir/new/1900000000.M4.host", "sieve/rules.sieve"} {
		if _, err := os.Stat(filepath.Join(userDir, name)); err != nil {
			t.Errorf("the new owner's %s: %v", name, err)
		}
	}

	// --- And is erased later as well ---
	if _, err := svc.Erase(ctx, subject, nil); err != nil {
		t.Fatal(err)
	}
	if m, a, r := left("mailboxes"), left("aliases"), left("messages"); m+a+r != 0 {
		t.Errorf("after the second erasure %d mailboxes, %d aliases, %d messages stay; want none", m, a, r)
	}

	for action, want := range map[string]int{"dsar.export": 1, "dsar.erase": 2, "dsar.reconcile": 2} {
		if n := count(`SELECT count(*) FROM audit_log WHERE action = $1 AND details->>'subject' = $2`, action, subject); n != want {
			t.Errorf("%d entries %s in the audit log, want %d", n, action, want)
		}
	}
}
