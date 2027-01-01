//go:build integration

package api_test

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Veltara-Works/vectis/internal/api"
	"github.com/Veltara-Works/vectis/internal/config"
	"github.com/Veltara-Works/vectis/internal/repository"
)

// call sends a request and returns the status, the error code and the data.
func (e *testEnv) call(t *testing.T, method, path, body string) (int, string, map[string]any) {
	t.Helper()
	resp := e.doRequest(t, method, path, body)
	parsed := parseBody(t, resp)
	data, _ := parsed["data"].(map[string]any)
	errObj, _ := parsed["error"].(map[string]any)
	code, _ := errObj["code"].(string)
	return resp.StatusCode, code, data
}

func cleanDomain(t *testing.T, env *testEnv, domainID string) {
	t.Cleanup(func() {
		for _, table := range []string{"aliases", "mailboxes"} {
			if _, err := env.pool.Exec(context.Background(), `DELETE FROM `+table+` WHERE domain_id = $1`, domainID); err != nil {
				t.Error(err)
			}
		}
	})
}

// Postfix and Dovecot look addresses up in lower case, so they are stored that way.
func TestNewNamesAreStoredInLowerCase(t *testing.T) {
	env := setupTestEnv(t)
	domainID, domain := seedDomain(t, env)
	cleanDomain(t, env, domainID)

	status, _, mb := env.call(t, "POST", "/api/v1/mailboxes", fmt.Sprintf(`{"domain_id":%q,"local_part":"John.Doe","password":"a-long-password-1"}`, domainID))
	if status != 201 || mb["local_part"] != "john.doe" {
		t.Errorf("mailbox John.Doe: got %d %v, want 201 john.doe", status, mb["local_part"])
	}
	if status, code, _ := env.call(t, "POST", "/api/v1/mailboxes", fmt.Sprintf(`{"domain_id":%q,"local_part":"JOHN.doe","password":"a-long-password-1"}`, domainID)); status != 409 || code != "MAILBOX_EXISTS" {
		t.Errorf("the same mailbox with other capitals: got %d %s, want 409 MAILBOX_EXISTS", status, code)
	}
	status, _, al := env.call(t, "POST", "/api/v1/aliases", fmt.Sprintf(`{"domain_id":%q,"source_local_part":"Sales","destination":"john.doe@%s"}`, domainID, domain))
	if status != 201 || al["source_local_part"] != "sales" {
		t.Errorf("alias Sales: got %d %v, want 201 sales", status, al["source_local_part"])
	}

	d, err := repository.NewDomainRepo(env.pool).Create(context.Background(), repository.DomainCreate{Name: "New-" + strings.ToUpper(domain)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { env.pool.Exec(context.Background(), `DELETE FROM domains WHERE id = $1`, d.ID) })
	if d.Name != "new-"+domain {
		t.Errorf("domain: got %s, want lower case", d.Name)
	}
	if found, err := repository.NewDomainRepo(env.pool).GetByName(context.Background(), "NEW-"+domain); err != nil || found == nil {
		t.Errorf("looking the domain up with capitals: got %v, %v", found, err)
	}
}

// Postfix asks the aliases first: a mailbox with the address of an alias gets no mail,
// unless the alias delivers to it too.
func TestAliasDoesNotTakeAMailboxsMail(t *testing.T) {
	env := setupTestEnv(t)
	domainID, domain := seedDomain(t, env)
	cleanDomain(t, env, domainID)
	addMailbox := func(name string) (int, string, map[string]any) {
		t.Helper()
		return env.call(t, "POST", "/api/v1/mailboxes", fmt.Sprintf(`{"domain_id":%q,"local_part":%q,"password":"a-long-password-1"}`, domainID, name))
	}
	addAlias := func(name, destination string) (int, string, map[string]any) {
		t.Helper()
		return env.call(t, "POST", "/api/v1/aliases", fmt.Sprintf(`{"domain_id":%q,"source_local_part":%q,"destination":%q}`, domainID, name, destination))
	}
	expect := func(what string, wantStatus int, wantCode string) func(int, string, map[string]any) string {
		return func(status int, code string, data map[string]any) string {
			t.Helper()
			if status != wantStatus || code != wantCode {
				t.Errorf("%s: got %d %s, want %d %s", what, status, code, wantStatus, wantCode)
			}
			id, _ := data["id"].(string)
			return id
		}
	}
	john, elsewhere := "john@"+domain, "boss@elsewhere.example"

	johnID := expect("mailbox", 201, "")(addMailbox("john"))
	expect("alias that takes the mail", 409, "MAILBOX_EXISTS")(addAlias("John", elsewhere))
	copyID := expect("alias that forwards a copy", 201, "")(addAlias("john", john+", "+elsewhere))
	expect("catch-all", 201, "")(addAlias("", elsewhere))
	expect("change to an alias that takes the mail", 409, "MAILBOX_EXISTS")(env.call(t, "PATCH", "/api/v1/aliases/"+copyID, fmt.Sprintf(`{"destination":%q}`, elsewhere)))
	expect("the same, switched off", 200, "")(env.call(t, "PATCH", "/api/v1/aliases/"+copyID, fmt.Sprintf(`{"destination":%q,"active":false}`, elsewhere)))
	expect("switched on again", 409, "MAILBOX_EXISTS")(env.call(t, "PATCH", "/api/v1/aliases/"+copyID, `{"active":true}`))

	// Somebody leaves: the mailbox is switched off, then the alias may have the mail.
	expect("mailbox off", 200, "")(env.call(t, "PATCH", "/api/v1/mailboxes/"+johnID, `{"active":false}`))
	expect("alias on", 200, "")(env.call(t, "PATCH", "/api/v1/aliases/"+copyID, `{"active":true}`))
	expect("mailbox on again", 409, "ALIAS_EXISTS")(env.call(t, "PATCH", "/api/v1/mailboxes/"+johnID, `{"active":true}`))
	expect("mailbox changed, still off", 200, "")(env.call(t, "PATCH", "/api/v1/mailboxes/"+johnID, `{"quota_mb":2048}`))

	infoID := expect("alias", 201, "")(addAlias("info", elsewhere))
	expect("mailbox without mail", 409, "ALIAS_EXISTS")(addMailbox("Info"))

	// From before this rule: it keeps working and can still be edited.
	if _, err := repository.NewMailboxRepo(env.pool).Create(context.Background(), repository.MailboxCreate{DomainID: domainID, LocalPart: "info", PasswordHash: "x"}); err != nil {
		t.Fatal(err)
	}
	expect("an old alias that takes the mail", 200, "")(env.call(t, "PATCH", "/api/v1/aliases/"+infoID, `{"destination":"other@elsewhere.example"}`))
}

// Names with capitals from before v0.1.74 are changed at the start of the API.
func TestLowercaseNames(t *testing.T) {
	env := setupTestEnv(t)
	ctx := context.Background()
	domainID, domain := seedDomain(t, env)
	cleanDomain(t, env, domainID)
	root := t.TempDir()

	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := env.pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	upper := strings.ToUpper(domain[:1]) + domain[1:]
	exec(`UPDATE domains SET name = $2 WHERE id = $1`, domainID, upper)
	mailboxes, aliases := repository.NewMailboxRepo(env.pool), repository.NewAliasRepo(env.pool)
	mailbox := func(name string) {
		t.Helper()
		m, err := mailboxes.Create(ctx, repository.MailboxCreate{DomainID: domainID, LocalPart: "tmp", PasswordHash: "x"})
		if err != nil {
			t.Fatal(err)
		}
		exec(`UPDATE mailboxes SET local_part = $2, updated_at = '2026-01-01' WHERE id = $1`, m.ID, name)
		dir := filepath.Join(root, upper, name)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "welcome"), []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	alias := func(name, destination string) {
		t.Helper()
		a, err := aliases.Create(ctx, repository.AliasCreate{DomainID: domainID, SourceLocalPart: "tmp", Destination: destination})
		if err != nil {
			t.Fatal(err)
		}
		exec(`UPDATE aliases SET source_local_part = $2 WHERE id = $1`, a.ID, name)
	}
	mailbox("Anna")
	mailbox("Bob")
	mailbox("bob") // two people: neither may get the other's mail
	alias("Sales", "anna@"+domain)
	alias("ANNA", "boss@elsewhere.example") // would take Anna's mail
	alias("Bob", "bob@"+domain+",boss@elsewhere.example")

	want := []string{"Bob", "anna", "bob"}
	wantAliases := []string{"ANNA", "bob", "sales"}
	for range 2 { // a second start changes nothing
		env.server.LowercaseNames(root)

		var name string
		if err := env.pool.QueryRow(ctx, `SELECT name FROM domains WHERE id = $1`, domainID).Scan(&name); err != nil || name != domain {
			t.Errorf("domain: got %s, %v, want %s", name, err, domain)
		}
		for table, w := range map[string][]string{"mailboxes": want, "aliases": wantAliases} {
			column := map[string]string{"mailboxes": "local_part", "aliases": "source_local_part"}[table]
			var got []string
			if err := env.pool.QueryRow(ctx, fmt.Sprintf(`SELECT array_agg(%s ORDER BY %[1]s COLLATE "C") FROM %s WHERE domain_id = $1`, column, table), domainID).Scan(&got); err != nil {
				t.Fatal(err)
			}
			if fmt.Sprint(got) != fmt.Sprint(w) {
				t.Errorf("%s: got %v, want %v", table, got, w)
			}
		}
		for now, before := range map[string]string{"anna": "Anna", "Bob": "Bob", "bob": "bob"} {
			if got, err := os.ReadFile(filepath.Join(root, domain, now, "welcome")); err != nil || string(got) != before {
				t.Errorf("mail of %s: got %q, %v, want that of %s", now, got, err, before)
			}
		}
	}

	// An erasure keeps what changed after it, so this must not count as a change.
	anna, err := mailboxes.GetByEmail(ctx, domainID, "ANNA")
	if err != nil || anna == nil || anna.UpdatedAt.UTC().Format(time.DateOnly) != "2026-01-01" {
		t.Errorf("anna: got %+v, %v, want updated_at unchanged", anna, err)
	}
	if bob, err := mailboxes.GetByEmail(ctx, domainID, "Bob"); err != nil || bob == nil || bob.LocalPart != "Bob" {
		t.Errorf("Bob, who shares the name with bob: got %+v, %v", bob, err)
	}
}

// The Setup Wizard and the Deliverability page name the same records.
func TestDNSRecords(t *testing.T) {
	env := setupTestEnv(t)
	domainID := createDomainForTest(t, env, "dns")
	status, _, data := env.call(t, http.MethodGet, "/api/v1/domains/"+domainID+"/dns", "")
	domain, _ := data["domain"].(string)
	if status != 200 || data["server"] != "test.example.com" {
		t.Fatalf("got %d %v", status, data)
	}
	got := map[string]map[string]any{}
	for _, r := range data["records"].([]any) {
		rec := r.(map[string]any)
		got[rec["id"].(string)] = rec
	}
	for id, w := range map[string][2]string{
		"mx":         {domain, "test.example.com"}, // the server's real name, not mail.<domain>
		"spf":        {domain, "v=spf1 mx a -all"},
		"dmarc":      {"_dmarc." + domain, "v=DMARC1; p=quarantine; rua=mailto:dmarc@" + domain + "; fo=1"},
		"server_spf": {"test.example.com", "v=spf1 a -all"},
	} {
		if r := got[id]; r["name"] != w[0] || r["value"] != w[1] {
			t.Errorf("%s: got %v, want %v", id, r, w)
		}
	}
	_, _, dk := env.call(t, http.MethodGet, "/api/v1/domains/"+domainID+"/dkim", "")
	if got["dkim"]["name"] != dk["dns_name"] || got["dkim"]["value"] != dk["dns_value"] || dk["dns_value"] == nil {
		t.Errorf("dkim: got %v, want what /dkim returns: %v", got["dkim"], dk)
	}
	if v, _ := got["verification"]["value"].(string); v == "" {
		t.Error("the verification record of an unverified domain is missing")
	}
	if got["verification"]["required"] != false || got["mx"]["required"] != true {
		t.Error("mail works without the verification record, so only the others are required")
	}

	if _, err := env.pool.Exec(context.Background(), `UPDATE domains SET verification_status = 'verified' WHERE id = $1`, domainID); err != nil {
		t.Fatal(err)
	}
	_, _, data = env.call(t, http.MethodGet, "/api/v1/domains/"+domainID+"/dns", "")
	if n := len(data["records"].([]any)); n != 5 {
		t.Errorf("verified domain: got %d records, want 5 without the verification record", n)
	}
}

// Identity providers send names as people write them.
func TestSCIM_UserNames(t *testing.T) {
	env := setupTestEnv(t)
	mock := activateLicenseWithFeatures(t, env, "scim", "basic_mail")
	defer mock.Close()
	defer deactivateLicense(t, env)
	domainID, domain := seedDomain(t, env)
	cleanDomain(t, env, domainID)
	token, _ := insertSCIMToken(t, env, true, nil)
	user := func(name string) string { return fmt.Sprintf(`{"schemas":[%q],"userName":%q}`, scimUserSchema, name) }

	resp := scimReq(t, env, "POST", "/scim/v2/Users", token, user("John.Doe@"+domain))
	created := parseBody(t, resp)
	if resp.StatusCode != 201 || created["userName"] != "john.doe@"+domain {
		t.Fatalf("create: got %d %v, want 201 in lower case", resp.StatusCode, created)
	}
	path := "/scim/v2/Users?filter=" + url.QueryEscape(fmt.Sprintf("userName eq %q", "John.Doe@"+domain))
	if list := parseBody(t, scimReq(t, env, "GET", path, token, "")); list["totalResults"] != 1.0 {
		t.Errorf("look up as sent: got %v, want the user", list)
	}
	if resp := scimReq(t, env, "PUT", "/scim/v2/Users/"+created["id"].(string), token, user("John.Doe@"+domain)); resp.StatusCode != 200 {
		t.Errorf("replace with the same name: got %d, want 200", resp.StatusCode)
	}

	if _, err := repository.NewAliasRepo(env.pool).Create(context.Background(), repository.AliasCreate{DomainID: domainID, SourceLocalPart: "info", Destination: "boss@elsewhere.example"}); err != nil {
		t.Fatal(err)
	}
	if resp := scimReq(t, env, "POST", "/scim/v2/Users", token, user("info@"+domain)); resp.StatusCode != 409 {
		t.Errorf("a user whose mail an alias takes: got %d, want 409", resp.StatusCode)
	}
}

func TestWebmailURL(t *testing.T) {
	env := setupTestEnv(t)
	for enabled, want := range map[bool]any{true: "https://mail.example.com/webmail/", false: nil} {
		cfg := &config.VectisConfig{Hostname: "mail.example.com"}
		cfg.Webmail.Enabled = enabled
		env.handler = api.New(env.pool, env.vk, api.Config{
			SessionTTL: 24, CookieSecret: "test-secret-32-chars-minimum-1234", Hostname: "mail.example.com",
			DKIMBasePath: t.TempDir(), VectisCfg: cfg, VectisSecrets: &config.VectisSecrets{},
		}, slog.New(slog.DiscardHandler)).Handler()
		if status, _, me := env.call(t, "GET", "/api/v1/auth/me", ""); status != 200 || me["webmail_url"] != want {
			t.Errorf("webmail on = %v: got %d %v, want %v", enabled, status, me["webmail_url"], want)
		}
	}
}
