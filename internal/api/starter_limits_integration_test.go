//go:build integration

package api_test

import (
	"context"
	"fmt"
	"testing"

	"github.com/Veltara-Works/vectis/internal/repository"
)

func TestStarterLimits(t *testing.T) {
	env := setupTestEnv(t)
	ctx := context.Background()
	deactivateLicense(t, env)

	domainID, _ := seedDomain(t, env)
	for range 3 {
		seedDomain(t, env)
	}
	t.Cleanup(func() {
		if _, err := env.pool.Exec(ctx, `DELETE FROM mailboxes WHERE domain_id = $1`, domainID); err != nil {
			t.Error(err)
		}
	})
	mailboxes := repository.NewMailboxRepo(env.pool)
	addMailbox := func(i int) {
		t.Helper()
		if _, err := mailboxes.Create(ctx, repository.MailboxCreate{DomainID: domainID, LocalPart: fmt.Sprintf("user%d", i), PasswordHash: "x"}); err != nil {
			t.Fatal(err)
		}
	}
	limits := func() map[string]any {
		t.Helper()
		resp := env.doRequest(t, "GET", "/api/v1/license/limits", "")
		data, ok := parseBody(t, resp)["data"].(map[string]any)
		if resp.StatusCode != 200 || !ok {
			t.Fatalf("GET /license/limits: got %d, want 200 with data", resp.StatusCode)
		}
		return data
	}

	// The database is shared, so compare with what other tests left behind.
	for i := range 25 {
		addMailbox(i)
	}
	full := limits()
	domains, err := repository.NewDomainRepo(env.pool).Count(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if full["over_limit"] != true || full["domains"] != float64(domains) ||
		full["starter_max_domains"] != 3.0 || full["starter_max_mailboxes_per_domain"] != 25.0 {
		t.Errorf("Starter with %d domains: got %v", domains, full)
	}
	addMailbox(25)
	if before, after := full["domains_over_mailbox_limit"].(float64), limits()["domains_over_mailbox_limit"]; after != before+1 {
		t.Errorf("domains over the mailbox limit after the 26th mailbox: got %v, want %v", after, before+1)
	}

	// The notice is for admins who manage the whole server.
	_, email := createAdmin(t, env, "admin")
	if resp := env.doAs(t, loginCookie(t, env, email, subAdminPassword), "GET", "/api/v1/license/limits", ""); resp.StatusCode != 200 {
		t.Errorf("admin: got %d, want 200", resp.StatusCode)
	}
	email = fmt.Sprintf("limits-da-%s@example.com", domainID)
	resp := env.doRequest(t, "POST", "/api/v1/admins",
		fmt.Sprintf(`{"email":%q,"password":%q,"role":"domain_admin","domain_ids":[%q]}`, email, subAdminPassword, domainID))
	resp.Body.Close()
	if resp.StatusCode != 201 {
		t.Fatalf("create domain admin: got %d", resp.StatusCode)
	}
	if resp := env.doAs(t, loginCookie(t, env, email, subAdminPassword), "GET", "/api/v1/license/limits", ""); resp.StatusCode != 403 {
		t.Errorf("domain admin: got %d, want 403", resp.StatusCode)
	}

	validonx := activateLicenseWithFeatures(t, env, "basic_mail", "analytics")
	t.Cleanup(func() { deactivateLicense(t, env) })
	endedYesterday := `UPDATE validonx_cache SET expires_at = NOW() - INTERVAL '1 day', license_data = jsonb_set(license_data, '{valid}', 'false')`
	for _, tc := range []struct {
		name, savedAnswer string
		serviceDown, over bool
	}{
		{name: "Pro"},
		{name: "Pro ended yesterday, paid again since", savedAnswer: endedYesterday},
		{name: "Pro ended yesterday, license service down", savedAnswer: endedYesterday, serviceDown: true, over: true},
		{name: "license never checked, license service down", savedAnswer: `DELETE FROM validonx_cache`, serviceDown: true},
	} {
		if tc.savedAnswer != "" {
			if _, err := env.pool.Exec(ctx, tc.savedAnswer); err != nil {
				t.Fatal(err)
			}
		}
		if tc.serviceDown {
			validonx.Close()
		}
		if got := limits(); got["over_limit"] != tc.over {
			t.Errorf("%s: got %v, want over_limit %v", tc.name, got, tc.over)
		}
	}
}
