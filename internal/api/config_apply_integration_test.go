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
