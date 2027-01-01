//go:build integration

package api_test

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/Veltara-Works/vectis/internal/auth"
	"github.com/Veltara-Works/vectis/internal/repository"
)

func mintKey(t *testing.T, env *testEnv, scope []string) (raw, id string) {
	t.Helper()
	raw, hash, prefix, err := auth.GenerateAPIKey()
	if err != nil {
		t.Fatal(err)
	}
	k, err := repository.NewAPIKeyRepo(env.pool).Create(context.Background(), repository.APIKeyCreate{
		AdminID: env.adminID, Name: "test", KeyHash: hash, KeyPrefix: prefix,
		ScopedDomainIDs: scope, RateLimit: 100000,
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw, k.ID
}

func seedDomain(t *testing.T, env *testEnv) (id, name string) {
	t.Helper()
	name = fmt.Sprintf("scope-%d.example.com", time.Now().UnixNano())
	d, err := repository.NewDomainRepo(env.pool).Create(context.Background(), repository.DomainCreate{Name: name})
	if err != nil {
		t.Fatal(err)
	}
	// Registered after setupTestEnv's pool.Close, so it runs before it.
	t.Cleanup(func() { env.pool.Exec(context.Background(), "DELETE FROM domains WHERE id = $1", d.ID) })
	return d.ID, name
}

// Every authenticated route must either check domain access in its handler (the
// list below) or refuse a domain-scoped API key. A new route that does neither
// fails here.
func TestScopedAPIKey_RefusedOnEveryPlatformRoute(t *testing.T) {
	env := setupTestEnv(t)
	env.cookie = ""
	domainID, _ := seedDomain(t, env)
	key, _ := mintKey(t, env, []string{domainID})

	domainAware := []string{
		"/api/v1/domains/{domainID}", "/api/v1/mailboxes", "/api/v1/aliases", "/api/v1/send",
		"/api/v1/messages", "/api/v1/api-keys", "/api/v1/webhooks", "/api/v1/tracking/",
		"/api/v1/abuse/", "/api/v1/analytics", "/api/v1/auth/me",
	}
	public := []string{
		"/api/v1/health", "/api/v1/version", "/api/v1/auth/login", "/api/v1/auth/reset-",
		"/api/v1/internal/inbound", "/api/v1/admin/license/revoke", "/api/v1/track/",
		"/api/v1/auth/oidc/providers", "/api/v1/auth/oidc/login", "/api/v1/auth/oidc/callback",
		"/api/v1/auth/saml/providers", "/api/v1/auth/saml/metadata", "/api/v1/auth/saml/login", "/api/v1/auth/saml/acs",
	}
	skip := func(method, route string) bool {
		if method == http.MethodGet && route == "/api/v1/domains" {
			return true // filtered by scope in the handler
		}
		for _, p := range append(domainAware, public...) {
			if strings.HasPrefix(route, p) && route != "/api/v1/health/{service}" {
				return true
			}
		}
		return !strings.HasPrefix(route, "/api/v1/")
	}

	checked := 0
	err := chi.Walk(env.handler.(chi.Routes), func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		route = strings.TrimSuffix(strings.ReplaceAll(route, "/*/", "/"), "/")
		if skip(method, route) {
			return nil
		}
		checked++
		path := strings.NewReplacer("{", "", "}", "").Replace(route)
		resp := env.doRequestWithHeader(t, method, path, "{}", "Authorization", "Bearer "+key)
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "API_KEY_DOMAIN_SCOPE") {
			t.Errorf("%s %s: scoped key got %d %.120s", method, route, resp.StatusCode, body)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if checked < 50 {
		t.Fatalf("only %d platform routes checked; is the route walk still working?", checked)
	}
	t.Logf("%d platform routes refuse a scoped key", checked)

	// The same key still works for its own domain, and an unscoped one still
	// reaches platform routes.
	if resp := env.doRequestWithHeader(t, "GET", "/api/v1/mailboxes?domain_id="+domainID, "", "Authorization", "Bearer "+key); resp.StatusCode != 200 {
		t.Errorf("scoped key on its own domain: got %d, want 200", resp.StatusCode)
	}
	full, _ := mintKey(t, env, nil)
	if resp := env.doRequestWithHeader(t, "GET", "/api/v1/admins", "", "Authorization", "Bearer "+full); resp.StatusCode != 200 {
		t.Errorf("unscoped key on /admins: got %d, want 200", resp.StatusCode)
	}
}

func TestScopedAPIKey_ManagesOnlyKeysInScope(t *testing.T) {
	env := setupTestEnv(t)
	env.cookie = ""
	d1, _ := seedDomain(t, env)
	d2, _ := seedDomain(t, env)
	key, keyID := mintKey(t, env, []string{d1})
	_, otherID := mintKey(t, env, []string{d2})
	_, fullID := mintKey(t, env, nil)
	bearer := "Bearer " + key

	resp := env.doRequestWithHeader(t, "GET", "/api/v1/api-keys", "", "Authorization", bearer)
	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), keyID) || strings.Contains(string(body), otherID) || strings.Contains(string(body), fullID) {
		t.Errorf("scoped key should list only keys in its scope, got %s", body)
	}
	for _, id := range []string{otherID, fullID} {
		if resp := env.doRequestWithHeader(t, "DELETE", "/api/v1/api-keys/"+id, "", "Authorization", bearer); resp.StatusCode != 403 {
			t.Errorf("revoking a key outside scope: got %d, want 403", resp.StatusCode)
		}
	}
	if resp := env.doRequestWithHeader(t, "DELETE", "/api/v1/api-keys/"+keyID, "", "Authorization", bearer); resp.StatusCode != 200 {
		t.Errorf("revoking itself: got %d, want 200", resp.StatusCode)
	}
}

// A mailbox name must never reach outside its domain's folder, at creation or,
// for a row that predates the check, at deletion.
func TestMailboxName_CannotEscapeDomainFolder(t *testing.T) {
	env := setupTestEnv(t)
	domainID, _ := seedDomain(t, env)
	_, victim := seedDomain(t, env)

	for _, lp := range []string{"..", "../" + victim + "/bob"} {
		resp := env.doRequest(t, "POST", "/api/v1/mailboxes",
			fmt.Sprintf(`{"domain_id":%q,"local_part":%q,"password":"long-enough-pw"}`, domainID, lp))
		if resp.StatusCode != 400 {
			t.Errorf("create %q: got %d, want 400", lp, resp.StatusCode)
		}
	}

	victimDir := filepath.Join("/var/vectis/mail", victim, "bob")
	if err := os.MkdirAll(victimDir, 0700); err != nil {
		t.Skipf("cannot create %s: %v", victimDir, err)
	}
	t.Cleanup(func() { os.RemoveAll(filepath.Join("/var/vectis/mail", victim)) })
	mb, err := repository.NewMailboxRepo(env.pool).Create(context.Background(), repository.MailboxCreate{
		DomainID: domainID, LocalPart: "../" + victim + "/bob", PasswordHash: "x",
	})
	if err != nil {
		t.Fatal(err)
	}
	resp := env.doRequestWithHeader(t, "DELETE", "/api/v1/mailboxes/"+mb.ID, "", "X-Confirm-Delete", "true")
	if resp.StatusCode != 200 {
		t.Errorf("delete old unsafe row: got %d, want 200", resp.StatusCode)
	}
	if _, err := os.Stat(victimDir); err != nil {
		t.Errorf("another domain's mail was deleted: %v", err)
	}
}

// A new mailbox must not show its owner the mail of whoever had the address before,
// unless the admin says so.
func TestCreateMailbox_MailOfAnEarlierMailbox(t *testing.T) {
	env := setupTestEnv(t)
	domainID, domain := seedDomain(t, env)
	domainDir := filepath.Join("/var/vectis/mail", domain)
	t.Cleanup(func() { os.RemoveAll(domainDir) })
	letter := func(name string) string { return filepath.Join(domainDir, name, "Maildir/cur/old.mail") }
	leave := func(name string) {
		if err := os.MkdirAll(filepath.Dir(letter(name)), 0700); err != nil {
			t.Skipf("cannot create %s: %v", domainDir, err)
		}
		if err := os.WriteFile(letter(name), []byte("x"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	create := func(name, more string) (int, string) {
		return statusAndCode(t, env.doRequest(t, "POST", "/api/v1/mailboxes",
			fmt.Sprintf(`{"domain_id":%q,"local_part":%q,"password":"long-enough-pw"%s}`, domainID, name, more)))
	}
	leave("kept")
	leave("gone")
	for _, tc := range []struct {
		name, more string
		status     int
		code       string
		mailThere  bool
	}{
		{"kept", "", 409, "OLD_MAIL_EXISTS", true},
		{"KEPT", "", 409, "OLD_MAIL_EXISTS", true},
		{"kept", `,"existing_mail":"perhaps"`, 400, "INVALID_EXISTING_MAIL", true},
		{"kept", `,"existing_mail":"keep"`, 201, "", true},
		{"gone", `,"existing_mail":"delete"`, 201, "", false},
		{"new", "", 201, "", false},
		// An address that is in use must not lose its mail.
		{"kept", `,"existing_mail":"delete"`, 409, "MAILBOX_EXISTS", true},
	} {
		status, code := create(tc.name, tc.more)
		_, err := os.Stat(letter(strings.ToLower(tc.name)))
		if status != tc.status || code != tc.code || (err == nil) != tc.mailThere {
			t.Errorf("%s%s: got %d %s, mail there %v; want %d %s, %v", tc.name, tc.more, status, code, err == nil, tc.status, tc.code, tc.mailThere)
		}
	}
}

// A webhook without a domain covers all domains, so a scoped key has to name one
// of its own.
func TestScopedAPIKey_NoServerWideWebhook(t *testing.T) {
	env := setupTestEnv(t)
	env.cookie = ""
	own, _ := seedDomain(t, env)
	other, _ := seedDomain(t, env)
	scoped, _ := mintKey(t, env, []string{own})
	full, _ := mintKey(t, env, nil)
	t.Cleanup(func() {
		if _, err := env.pool.Exec(context.Background(), `DELETE FROM webhooks WHERE created_by = $1`, env.adminID); err != nil {
			t.Error(err)
		}
	})

	for _, tc := range []struct {
		name, key, domain string
		status            int
		code              any
	}{
		{"scoped key, no domain", scoped, "", 403, "API_KEY_DOMAIN_SCOPE"},
		{"scoped key, null domain", scoped, `,"domain_id":null`, 403, "API_KEY_DOMAIN_SCOPE"},
		{"scoped key, empty domain", scoped, `,"domain_id":""`, 403, "API_KEY_DOMAIN_SCOPE"},
		{"scoped key, someone else's domain", scoped, `,"domain_id":"` + other + `"`, 403, "FORBIDDEN"},
		{"scoped key, its own domain", scoped, `,"domain_id":"` + own + `"`, 201, nil},
		{"unscoped key, no domain", full, "", 201, nil},
		{"unscoped key, empty domain", full, `,"domain_id":""`, 201, nil},
	} {
		body := `{"url":"https://93.184.216.34/hook","events":["mail.received.full"]` + tc.domain + `}`
		resp := env.doRequestWithHeader(t, "POST", "/api/v1/webhooks", body, "Authorization", "Bearer "+tc.key)
		errObj, _ := parseBody(t, resp)["error"].(map[string]any)
		if resp.StatusCode != tc.status || errObj["code"] != tc.code {
			t.Errorf("%s: got %d %v, want %d %v", tc.name, resp.StatusCode, errObj["code"], tc.status, tc.code)
		}
	}
}
