//go:build integration

package api_test

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Veltara-Works/vectis/internal/api"
	"github.com/Veltara-Works/vectis/internal/config"
	"github.com/Veltara-Works/vectis/internal/engine"
	"github.com/Veltara-Works/vectis/internal/repository"
)

// Reload Config on the dashboard writes and reloads the spam filter, and nothing else:
// this container doesn't see the files of the other services.
func TestConfigApply(t *testing.T) {
	env := setupTestEnv(t)
	domainID := createDomainForTest(t, env, "reload")
	ctx := context.Background()

	var asked []string
	var broken bool
	orch := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Actions []engine.ServiceAction `json:"actions"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		var results []engine.ReloadResult
		for _, a := range req.Actions {
			if a.Action != "none" {
				asked = append(asked, a.Service+" "+a.Action)
				res := engine.ReloadResult{Service: a.Service, Action: a.Action, Success: !broken}
				if broken {
					res.Error = "container is restarting"
				}
				results = append(results, res)
			}
		}
		json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"results": results}})
	}))
	defer orch.Close()

	gen := t.TempDir()
	start := func(pool *pgxpool.Pool) {
		env.handler = api.New(pool, env.vk, api.Config{
			SessionTTL: 24, CookieSecret: "test-secret-32-chars-minimum-1234", Hostname: "mail.example.com",
			DKIMBasePath: t.TempDir(), GenDir: gen, OrchestratorURL: orch.URL, OrchestratorToken: "test",
			VectisCfg: &config.VectisConfig{Hostname: "mail.example.com"}, VectisSecrets: &config.VectisSecrets{},
		}, slog.New(slog.DiscardHandler)).Handler()
	}
	start(env.pool)

	type answer struct {
		status  int
		changed []string
		success bool
		errors  string
	}
	call := func(method, path, list string) (a answer) {
		t.Helper()
		asked = nil
		resp := env.doRequest(t, method, path, "")
		a.status = resp.StatusCode
		data, _ := parseBody(t, resp)["data"].(map[string]any)
		a.success, _ = data["success"].(bool)
		diffs, _ := data[list].([]any)
		for _, d := range diffs {
			a.changed = append(a.changed, d.(map[string]any)["path"].(string))
		}
		a.errors = fmt.Sprint(data["results"])
		return a
	}
	apply := func() answer { t.Helper(); return call("POST", "/api/v1/config/apply", "diffs") }

	// The first click, on a server without any of the files.
	got := apply()
	if got.status != 200 || !got.success || len(got.changed) == 0 {
		t.Fatalf("first click: %+v", got)
	}
	if want := []string{"rspamd restart"}; !slices.Equal(asked, want) {
		t.Errorf("first click: asked for %q, want %q", asked, want)
	}
	if entries, err := os.ReadDir(gen); err != nil || len(entries) != 1 || entries[0].Name() != "rspamd" {
		t.Errorf("written: %v, %v; want the folder of the spam filter only", entries, err)
	}

	// Nothing changed: Rspamd still loads its files, in case it missed something before.
	got = apply()
	if want := []string{"rspamd reload"}; !got.success || len(got.changed) != 0 || !slices.Equal(asked, want) {
		t.Errorf("second click: %+v, asked for %q; want no changes and %q", got, asked, want)
	}

	// A new entry shows up in the diff, and a reload that fails isn't a success.
	const list = "rspamd/maps/allow_domain.map"
	if _, err := repository.NewSpamListRepo(env.pool).Create(ctx, repository.SpamListCreate{
		DomainID: domainID, Kind: repository.SpamListAllow, Scope: "domain", Pattern: "partner.example"}); err != nil {
		t.Fatal(err)
	}
	if got = call("GET", "/api/v1/config/diff", "files"); !slices.Equal(got.changed, []string{list}) || asked != nil {
		t.Errorf("diff: %+v, asked for %q; want only %s", got, asked, list)
	}
	broken = true
	if got = apply(); got.status != 200 || got.success || !strings.Contains(got.errors, "container is restarting") {
		t.Errorf("failed reload: %+v, want no success and the reason", got)
	}
	broken = false
	if got = apply(); !got.success || !slices.Equal(asked, []string{"rspamd reload"}) {
		t.Errorf("the next click: %+v, asked for %q; want another reload", got, asked)
	}

	// Lists that can't be read must not end up as empty ones.
	schema := fmt.Sprintf("unreadable_%d", time.Now().UnixNano())
	if _, err := env.pool.Exec(ctx, "CREATE SCHEMA "+schema+"; CREATE TABLE "+schema+".domain_spam_lists (id int)"); err != nil {
		t.Fatal(err)
	}
	defer env.pool.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE")
	cfg := env.pool.Config()
	cfg.ConnConfig.RuntimeParams["search_path"] = schema + ",public"
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	start(pool)
	if got = apply(); got.status != 500 || asked != nil {
		t.Errorf("unreadable lists: %+v, asked for %q; want an error and no reload", got, asked)
	}
	if got = call("GET", "/api/v1/config/diff", "files"); got.status != 500 {
		t.Errorf("diff with unreadable lists: %+v, want an error", got)
	}
	if content, err := os.ReadFile(filepath.Join(gen, list)); err != nil || !strings.Contains(string(content), "partner.example") {
		t.Errorf("%s: %q, %v; want the entry to be still there", list, content, err)
	}
}

// `vectis config apply` doesn't restart the api. What the api writes afterwards must follow
// config.yaml as it is now, not as it was when the api started.
func TestConfigApplyUsesTheCurrentSettings(t *testing.T) {
	env := setupTestEnv(t)
	domainID := createDomainForTest(t, env, "current")
	orch := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"data":{"results":[{"service":"rspamd","action":"reload","success":true}]}}`)
	}))
	defer orch.Close()

	gen, dir := t.TempDir(), t.TempDir()
	example := func(name string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join("..", "..", name+".example"))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	write := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	settings := func(spam, greylist string) string {
		s := regexp.MustCompile(`(?m)^(  spam_threshold:).*`).ReplaceAllString(example("config.yaml"), "$1 "+spam)
		return regexp.MustCompile(`(?m)^(  greylist_enabled:).*`).ReplaceAllString(s, "$1 "+greylist)
	}
	write("secrets.yaml", example("secrets.yaml"))
	write("config.yaml", settings("6.1", "false"))
	cfg, secrets, err := config.LoadAll(dir)
	if err != nil {
		t.Fatal(err)
	}
	env.handler = api.New(env.pool, env.vk, api.Config{
		SessionTTL: 24, CookieSecret: "test-secret-32-chars-minimum-1234", Hostname: "mail.example.com",
		DKIMBasePath: t.TempDir(), GenDir: gen, ConfigDir: dir, OrchestratorURL: orch.URL, OrchestratorToken: "test",
		VectisCfg: cfg, VectisSecrets: secrets,
	}, slog.New(slog.DiscardHandler)).Handler()

	has := func(file, want string) {
		t.Helper()
		if content, err := os.ReadFile(filepath.Join(gen, "rspamd", file)); err != nil || !strings.Contains(string(content), want) {
			t.Errorf("%s: %v; want %q in it:\n%s", file, err, want, content)
		}
	}
	apply := func(want int) string {
		t.Helper()
		resp := env.doRequest(t, "POST", "/api/v1/config/apply", "")
		body := fmt.Sprint(parseBody(t, resp))
		if resp.StatusCode != want {
			t.Fatalf("config/apply: %d %s, want %d", resp.StatusCode, body, want)
		}
		return body
	}
	apply(200)
	has("actions.conf", "6.1")

	write("config.yaml", settings("7.2", "true"))
	apply(200)
	has("actions.conf", "7.2")

	// The file with the settings per domain follows it as well when a domain changes.
	mock := activateLicenseWithFeatures(t, env, "basic_mail", "advanced_spam")
	defer mock.Close()
	defer deactivateLicense(t, env)
	if resp := env.doRequest(t, "PATCH", "/api/v1/domains/"+domainID, `{"greylist_enabled": false}`); resp.StatusCode != 200 {
		t.Fatalf("domain: %d", resp.StatusCode)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		content, _ := os.ReadFile(filepath.Join(gen, "rspamd", "settings.conf"))
		if strings.Contains(string(content), "current") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("settings.conf doesn't turn greylisting off for the domain:\n%s", content)
		}
		time.Sleep(50 * time.Millisecond)
	}

	// The first servers have no superuser password in secrets.yaml. Only a new server needs it.
	write("secrets.yaml", regexp.MustCompile(`(?m)^  superuser_password:.*\n`).ReplaceAllString(example("secrets.yaml"), ""))
	write("config.yaml", settings("7.3", "true"))
	apply(200)
	has("actions.conf", "7.3")

	// An edit that isn't finished, or a value that `vectis config apply` refuses: the
	// button says so and changes nothing.
	write("config.yaml", settings("0", "true"))
	apply(422)
	write("config.yaml", "hostname: [")
	if body := apply(422); !strings.Contains(body, "vectis config validate") {
		t.Errorf("answer %s; want the command that shows the error", body)
	}
	has("actions.conf", "7.3")
}
