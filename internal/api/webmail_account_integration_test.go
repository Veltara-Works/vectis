//go:build integration

package api_test

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Veltara-Works/vectis/internal/api"
)

// fakeWebmail answers like the orchestrator's /internal/webmail/account.
type fakeWebmail struct {
	sync.Mutex
	accounts map[string]bool
	down     bool
}

func (f *fakeWebmail) set(address string, there, down bool) {
	f.Lock()
	defer f.Unlock()
	f.accounts[address], f.down = there, down
}

func (f *fakeWebmail) has(address string) bool {
	f.Lock()
	defer f.Unlock()
	return f.accounts[address]
}

func (f *fakeWebmail) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.Lock()
	defer f.Unlock()
	var req struct {
		Address string `json:"address"`
		Action  string `json:"action"`
	}
	if r.URL.Path != "/internal/webmail/account" || json.NewDecoder(r.Body).Decode(&req) != nil || f.down {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	found, more := f.accounts[req.Address], ""
	if req.Action == "export" && found {
		more = `,"data":{"accounts":[{"contacts":[{"name":"Ann"}]}]}`
	}
	fmt.Fprintf(w, `{"data":{"found":%v%s}}`, found, more)
	if req.Action == "remove" {
		delete(f.accounts, req.Address)
	}
}

// The webmail keeps contacts and settings by address. They go with the mailbox, and a
// new mailbox with the address never gets them unasked.
func TestWebmailDataFollowsTheMailbox(t *testing.T) {
	webmail := &fakeWebmail{accounts: map[string]bool{}}
	orch := httptest.NewServer(webmail)
	t.Cleanup(orch.Close)
	env := setupTestEnv(t, func(c *api.Config) { c.OrchestratorURL, c.OrchestratorToken = orch.URL, "tok" })
	domainID, domain := seedDomain(t, env)
	t.Cleanup(func() { os.RemoveAll(filepath.Join("/var/vectis/mail", domain)) })
	bob := "bob@" + domain
	create := func(more string) (int, map[string]any) {
		status, code, data := env.call(t, http.MethodPost, "/api/v1/mailboxes",
			fmt.Sprintf(`{"domain_id":%q,"local_part":"bob","password":"long-enough-pw"%s}`, domainID, more))
		if data == nil {
			data = map[string]any{}
		}
		data["code"] = code
		return status, data
	}
	remove := func(id any) map[string]any {
		t.Helper()
		resp := env.doRequestWithHeader(t, http.MethodDelete, fmt.Sprintf("/api/v1/mailboxes/%s", id), "", "X-Confirm-Delete", "true")
		body := parseBody(t, resp)
		if resp.StatusCode != 200 {
			t.Fatalf("delete: got %d %v", resp.StatusCode, body)
		}
		data, _ := body["data"].(map[string]any)
		return data
	}

	webmail.set(bob, true, false)
	if status, got := create(""); status != 409 || got["code"] != "OLD_MAIL_EXISTS" {
		t.Fatalf("old webmail data: got %d %v, want 409 OLD_MAIL_EXISTS", status, got["code"])
	}
	status, got := create(`,"existing_mail":"keep"`)
	if status != 201 || !webmail.has(bob) {
		t.Fatalf("keep: got %d, webmail data there: %v", status, webmail.has(bob))
	}
	if data := remove(got["id"]); data["warning"] != nil || webmail.has(bob) {
		t.Errorf("delete: got %v, webmail data there: %v", data, webmail.has(bob))
	}

	webmail.set(bob, true, false)
	if status, got = create(`,"existing_mail":"delete"`); status != 201 || webmail.has(bob) {
		t.Fatalf("delete before create: got %d, webmail data there: %v", status, webmail.has(bob))
	}

	// A webmail that doesn't answer: the deletion goes through and says what is still to
	// come, and nobody gets a mailbox with somebody else's contacts.
	webmail.set(bob, true, true)
	if data := remove(got["id"]); data["warning"] == nil {
		t.Error("delete without an answer from the webmail: no warning")
	}
	for _, more := range []string{"", `,"existing_mail":"delete"`} {
		if status, got := create(more); status != 503 || got["code"] != "WEBMAIL_UNAVAILABLE" {
			t.Errorf("create%s without an answer: got %d %v, want 503", more, status, got["code"])
		}
	}
	if status, _ := create(`,"existing_mail":"keep"`); status != 201 {
		t.Errorf("keep without an answer: got %d, want 201", status)
	}
}

// What the webmail couldn't delete at first is deleted as soon as it answers.
func TestWebmailDataIsDeletedLater(t *testing.T) {
	webmail := &fakeWebmail{accounts: map[string]bool{}}
	orch := httptest.NewServer(webmail)
	t.Cleanup(orch.Close)
	env := setupTestEnv(t, func(c *api.Config) { c.OrchestratorURL, c.OrchestratorToken = orch.URL, "tok" })
	domainID, domain := seedDomain(t, env)
	_, _, data := env.call(t, http.MethodPost, "/api/v1/mailboxes", fmt.Sprintf(`{"domain_id":%q,"local_part":"bob","password":"long-enough-pw"}`, domainID))
	bob := "bob@" + domain
	webmail.set(bob, true, true)
	resp := env.doRequestWithHeader(t, http.MethodDelete, fmt.Sprintf("/api/v1/mailboxes/%s", data["id"]), "", "X-Confirm-Delete", "true")
	if body := parseBody(t, resp); resp.StatusCode != 200 || !strings.Contains(fmt.Sprint(body), "as soon as it does") {
		t.Errorf("delete: got %d %v", resp.StatusCode, body)
	}
	webmail.set(bob, true, false)
	env.server.StartWebmailPurger()
	t.Cleanup(env.server.StopWebmailPurger)
	for i := 0; webmail.has(bob) && i < 100; i++ {
		time.Sleep(20 * time.Millisecond)
	}
	if webmail.has(bob) {
		t.Error("the webmail data is still there")
	}
}

// An identity provider can't be asked what to do with old webmail data, so it gets a refusal.
func TestWebmailDataAndSCIM(t *testing.T) {
	webmail := &fakeWebmail{accounts: map[string]bool{}}
	orch := httptest.NewServer(webmail)
	t.Cleanup(orch.Close)
	env := setupTestEnv(t, func(c *api.Config) { c.OrchestratorURL, c.OrchestratorToken = orch.URL, "tok" })
	mock := activateLicenseWithFeatures(t, env, "scim", "basic_mail")
	defer mock.Close()
	defer deactivateLicense(t, env)
	_, domain := seedDomain(t, env)
	token, _ := insertSCIMToken(t, env, true, nil)
	bob := "bob@" + domain
	for _, tc := range []struct {
		name        string
		there, down bool
		want        int
	}{
		{"old webmail data", true, false, http.StatusConflict},
		{"no answer", true, true, http.StatusServiceUnavailable},
		{"nothing old", false, false, http.StatusCreated},
	} {
		webmail.set(bob, tc.there, tc.down)
		// In capitals: the webmail is asked for the address as it is stored.
		resp := scimReq(t, env, http.MethodPost, "/scim/v2/Users", token, fmt.Sprintf(`{"schemas":[%q],"userName":%q,"active":true}`, scimUserSchema, "Bob@"+domain))
		if body := parseBody(t, resp); resp.StatusCode != tc.want {
			t.Errorf("%s: got %d %v, want %d", tc.name, resp.StatusCode, body, tc.want)
		}
	}
}

// An export can take longer than the server gives other answers, and one that breaks
// off must not look complete.
func TestDSARExportDownload(t *testing.T) {
	const writeTimeout = 300 * time.Millisecond
	orch := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(2 * writeTimeout)
		fmt.Fprint(w, `{"data":{"found":false}}`)
	}))
	t.Cleanup(orch.Close)
	env := setupTestEnv(t, func(c *api.Config) { c.OrchestratorURL, c.OrchestratorToken = orch.URL, "tok" })
	mock := activateLicenseWithFeatures(t, env, "dsar", "basic_mail")
	defer mock.Close()
	defer deactivateLicense(t, env)
	domainID, domain := seedDomain(t, env)
	if _, err := env.pool.Exec(context.Background(), `INSERT INTO mailboxes (id, domain_id, local_part, password_hash) VALUES (gen_random_uuid(), $1, 'bob', 'x')`, domainID); err != nil {
		t.Fatal(err)
	}
	cur := filepath.Join("/var/vectis/mail", domain, "bob/Maildir/cur")
	t.Cleanup(func() { os.RemoveAll(filepath.Join("/var/vectis/mail", domain)) })
	if err := os.MkdirAll(cur, 0o755); err != nil {
		t.Skipf("cannot create %s: %v", cur, err)
	}
	mail := make([]byte, 8<<20) // random, so that it stays large in the zip and doesn't fit into socket buffers
	_, _ = rand.Read(mail)
	if err := os.WriteFile(filepath.Join(cur, "1.mail:2,S"), mail, 0o644); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewUnstartedServer(env.handler)
	srv.Config.WriteTimeout = writeTimeout
	srv.Start()
	t.Cleanup(srv.Close)
	export := func() ([]byte, error) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/dsar/export?subject=bob@"+domain, nil)
		req.AddCookie(&http.Cookie{Name: "vectis_session", Value: env.cookie})
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			b, _ := io.ReadAll(resp.Body)
			t.Fatalf("export: got %d %s", resp.StatusCode, b)
		}
		time.Sleep(2 * writeTimeout) // a slow reader
		return io.ReadAll(resp.Body)
	}

	data, err := export()
	if err != nil {
		t.Fatalf("slow export: %v", err)
	}
	if zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data))); err != nil || len(zr.File) != 2 {
		t.Errorf("slow export: no complete zip: %v", err)
	}

	if err := os.Symlink("2.mail", filepath.Join(cur, "2.mail")); err != nil { // can't be read
		t.Fatal(err)
	}
	if data, err := export(); err == nil {
		t.Errorf("export that breaks off: the client got %d bytes and no error", len(data))
	}
}

// Deleting a lot of mail takes longer than the server's WriteTimeout. The caller still
// gets an answer, and if they hang up, the work is finished all the same.
func TestSlowMailDelete(t *testing.T) {
	const writeTimeout = 300 * time.Millisecond
	started := make(chan struct{}, 8)
	orch := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct{ Action string }
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Action == "remove" {
			started <- struct{}{}
			time.Sleep(2 * writeTimeout)
		}
		fmt.Fprint(w, `{"data":{"found":true}}`)
	}))
	t.Cleanup(orch.Close)
	env := setupTestEnv(t, func(c *api.Config) { c.OrchestratorURL, c.OrchestratorToken = orch.URL, "tok" })
	domainID, _ := seedDomain(t, env)
	srv := httptest.NewUnstartedServer(env.handler)
	srv.Config.WriteTimeout = writeTimeout
	srv.Start()
	t.Cleanup(srv.Close)

	call := func(what string, hangUp bool, method, path, body string, wantStatus int, logged string, args ...any) {
		t.Helper()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		if hangUp {
			go func() { <-started; cancel() }()
		}
		req, _ := http.NewRequestWithContext(ctx, method, srv.URL+"/api/v1/mailboxes"+path, strings.NewReader(body))
		req.AddCookie(&http.Cookie{Name: "vectis_session", Value: env.cookie})
		req.Header.Set("X-Confirm-Delete", "true")
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			resp.Body.Close()
		}
		if !hangUp {
			if err != nil || resp.StatusCode != wantStatus {
				t.Errorf("slow %s: got %v %v, want an answer", what, resp, err)
				return
			}
			<-started
		}
		n := 0
		for i := 0; i < 100 && n == 0; i++ {
			_ = env.pool.QueryRow(context.Background(), `SELECT count(*) FROM audit_log WHERE `+logged, args...).Scan(&n)
			time.Sleep(20 * time.Millisecond)
		}
		if n != 1 {
			t.Errorf("%s, hang up %v: not finished, or not in the audit log", what, hangUp)
		}
	}
	for _, hangUp := range []bool{false, true} {
		var id string
		if err := env.pool.QueryRow(context.Background(), `INSERT INTO mailboxes (id, domain_id, local_part, password_hash) VALUES (gen_random_uuid(), $1, 'bob', 'x') RETURNING id`, domainID).Scan(&id); err != nil {
			t.Fatal(err)
		}
		call("delete", hangUp, http.MethodDelete, "/"+id, "", 200,
			`action = 'mailbox.delete' AND resource_id = $1 AND (details->>'webmail_removed')::boolean`, id)

		name := fmt.Sprintf("slow-%v", hangUp)
		call("create", hangUp, http.MethodPost, "",
			fmt.Sprintf(`{"domain_id":%q,"local_part":%q,"password":"Long-Enough-Pass-2027!","existing_mail":"delete"}`, domainID, name), 201,
			`action = 'mailbox.create' AND details->>'local_part' = $1`, name)
	}
}
