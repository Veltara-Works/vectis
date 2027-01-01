//go:build integration

package api_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"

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
		Remove  bool   `json:"remove"`
	}
	if r.URL.Path != "/internal/webmail/account" || json.NewDecoder(r.Body).Decode(&req) != nil || f.down {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	fmt.Fprintf(w, `{"data":{"found":%v}}`, f.accounts[req.Address])
	if req.Remove {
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

	// A webmail that doesn't answer: the deletion goes through and says so, and nobody
	// gets a mailbox with somebody else's contacts.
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
