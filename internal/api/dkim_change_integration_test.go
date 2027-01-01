//go:build integration

package api_test

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Veltara-Works/vectis/internal/api"
	"github.com/Veltara-Works/vectis/internal/config"
	"github.com/Veltara-Works/vectis/internal/engine"
)

// Mail must stay signed with the old DKIM key until the new one's record is
// published, and every change has to reach the mail filter at once.
func TestDKIMKeyChange(t *testing.T) {
	env := setupTestEnv(t)
	broken := false
	orch := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		res := engine.ReloadResult{Service: "rspamd", Action: "reload", Success: !broken}
		if broken {
			res.Error = "container is restarting"
		}
		json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"results": []engine.ReloadResult{res}}})
	}))
	defer orch.Close()
	gen, keys := t.TempDir(), t.TempDir()
	env.handler = api.New(env.pool, env.vk, api.Config{
		SessionTTL: 24, CookieSecret: "test-secret-32-chars-minimum-1234", Hostname: "mail.example.com",
		DKIMBasePath: keys, GenDir: gen, OrchestratorURL: orch.URL, OrchestratorToken: "test",
		VectisCfg: &config.VectisConfig{Hostname: "mail.example.com"}, VectisSecrets: &config.VectisSecrets{},
	}, slog.New(slog.DiscardHandler)).Handler()

	base := "/api/v1/domains/" + createDomainForTest(t, env, "dkim")
	call := func(method, path, body string, wantStatus int, wantCode string) map[string]any {
		t.Helper()
		status, code, data := env.call(t, method, base+path, body)
		if status != wantStatus || code != wantCode {
			t.Fatalf("%s %s %s: got %d %s, want %d %s", method, path, body, status, code, wantStatus, wantCode)
		}
		return data
	}
	// signs reports whether the mail filter's file names this key.
	signs := func(keyPath any) bool {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(gen, "rspamd/dkim_signing.conf"))
		if err != nil {
			t.Fatal(err)
		}
		return strings.Contains(string(b), keyPath.(string))
	}
	record := func(id string) any {
		t.Helper()
		for _, r := range call("GET", "/dns", "", 200, "")["records"].([]any) {
			if rec := r.(map[string]any); rec["id"] == id {
				return rec["value"]
			}
		}
		return nil
	}

	old := call("GET", "/dkim", "", 200, "")
	if !signs(old["key_path"]) {
		t.Fatal("a new domain isn't signed")
	}
	call("POST", "/dkim/generate", "", 409, "DKIM_KEY_EXISTS")
	call("POST", "/dkim/activate", "", 409, "NO_NEXT_DKIM_KEY")
	call("DELETE", "/dkim/next", "", 409, "NO_NEXT_DKIM_KEY")

	// Step one changes nothing for mail.
	next := call("POST", "/dkim/rotate", "", 200, "")
	if again := call("POST", "/dkim/rotate", "", 200, ""); next["key_path"] == old["key_path"] || again["dns_value"] != next["dns_value"] {
		t.Errorf("new key %v, the second time %v; want the same new one", next["dns_name"], again["dns_name"])
	}
	if now := call("GET", "/dkim", "", 200, ""); now["dns_value"] != old["dns_value"] || !signs(old["key_path"]) || signs(next["key_path"]) {
		t.Error("the new key is in use before its record is published")
	}
	if record("dkim") != old["dns_value"] || record("dkim_next") != next["dns_value"] {
		t.Error("the list of DNS records doesn't show both keys")
	}
	call("POST", "/dkim/activate", "", 409, "DKIM_RECORD_NOT_FOUND")

	// Cancelled: the next attempt gets another selector, because this record may be published.
	call("DELETE", "/dkim/next", "", 200, "")
	second := call("POST", "/dkim/rotate", "", 200, "")
	if second["dns_name"] == next["dns_name"] || second["dns_value"] == next["dns_value"] {
		t.Errorf("a cancelled key came back: %v", second["dns_name"])
	}

	// Step two.
	if done := call("POST", "/dkim/activate", `{"force":true}`, 200, ""); done["selector"] != second["selector"] || done["old_dns_name"] != old["dns_name"] {
		t.Errorf("switched: %v", done)
	}
	if now := call("GET", "/dkim", "", 200, ""); now["dns_value"] != second["dns_value"] || !signs(second["key_path"]) || signs(old["key_path"]) {
		t.Error("the new key isn't in use after the switch")
	}
	if record("dkim_next") != nil {
		t.Error("the new key is still shown as waiting")
	}
	if _, err := os.Stat(old["key_path"].(string)); err != nil {
		t.Errorf("the old key file is gone: %v", err)
	}

	// The settings of a domain reach the filter at once too.
	call("PATCH", "", `{"dkim_enabled":false}`, 200, "")
	if signs(second["key_path"]) {
		t.Error("still signed after signing was switched off")
	}
	call("PATCH", "", `{"dkim_enabled":true}`, 200, "")
	if !signs(second["key_path"]) {
		t.Error("not signed after signing was switched on")
	}

	// So does another name for the same key, but not the name of another key.
	call("PATCH", "", `{"dkim_selector":"renamed"}`, 200, "")
	if b, err := os.ReadFile(filepath.Join(gen, "rspamd/dkim_signing.conf")); err != nil || !strings.Contains(string(b), `"renamed"`) || !signs(second["key_path"]) {
		t.Errorf("the new selector isn't in use: %v", err)
	}
	call("PATCH", "", `{"dkim_selector":"`+next["selector"].(string)+`"}`, 409, "DKIM_SELECTOR_IN_USE")

	// Two requests at once get the same key.
	answers := make(chan string, 2)
	for range 2 {
		go func() {
			resp := env.doRequest(t, "POST", base+"/dkim/rotate", "")
			defer resp.Body.Close()
			var a struct {
				Data struct {
					Value string `json:"dns_value"`
				} `json:"data"`
			}
			json.NewDecoder(resp.Body).Decode(&a)
			answers <- a.Data.Value
		}()
	}
	if a, b := <-answers, <-answers; a == "" || a != b || a != record("dkim_next") {
		t.Errorf("two requests at once: %.60q and %.60q", a, b)
	}

	// A filter that can't load the key is reported.
	broken = true
	call("PATCH", "", `{"dkim_enabled":true}`, 500, "DKIM_NOT_APPLIED")
	call("POST", "/dkim/activate", `{"force":true}`, 500, "DKIM_NOT_APPLIED")
	broken = false

	// A key whose file is lost may be made again.
	if err := os.RemoveAll(keys); err != nil {
		t.Fatal(err)
	}
	lost := call("GET", "", "", 200, "")["dkim_selector"]
	if fresh := call("POST", "/dkim/generate", "", 200, ""); !signs(fresh["key_path"]) || fresh["selector"] == lost {
		t.Errorf("the key made for the lost %v has the selector %v; want another one, in use", lost, fresh["selector"])
	}
}
