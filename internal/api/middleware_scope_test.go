package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/Veltara-Works/vectis/internal/auth"
)

// TestDomainInScope locks the API-key domain-scoping decision used by
// canAccessDomain: an empty scope list = unscoped (all domains), otherwise the
// domain must be explicitly listed. This is the control that stops a
// domain-scoped key from reaching other domains' resources.
func TestDomainInScope(t *testing.T) {
	cases := []struct {
		name   string
		scoped []string
		domain string
		want   bool
	}{
		{"empty scope = all domains", nil, "d1", true},
		{"empty slice = all domains", []string{}, "d1", true},
		{"listed domain allowed", []string{"d1", "d2"}, "d2", true},
		{"unlisted domain denied", []string{"d1", "d2"}, "d3", false},
		{"single scope match", []string{"d1"}, "d1", true},
		{"single scope mismatch", []string{"d1"}, "d2", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := domainInScope(tc.scoped, tc.domain); got != tc.want {
				t.Fatalf("domainInScope(%v, %q) = %v, want %v", tc.scoped, tc.domain, got, tc.want)
			}
		})
	}
}

// scopeCtx builds a request context mirroring what authMiddleware stashes: an
// admin role and, for API-key principals, the key id + ScopedDomainIDs. A nil
// keyScope means session auth (no key); a non-nil (incl. empty) slice means an
// API key with that scope.
func scopeCtx(role string, keyScope []string) context.Context {
	ctx := context.WithValue(context.Background(), ctxAdminRole, role)
	if keyScope != nil {
		ctx = context.WithValue(ctx, ctxAPIKeyID, "key-1")
		ctx = context.WithValue(ctx, ctxAPIKeyScope, keyScope)
	}
	return ctx
}

// TestIntersectDomainIDs locks the R3 set-intersection helper: the result is
// always a non-nil explicit allow-list (empty = no access), never nil ("all").
func TestIntersectDomainIDs(t *testing.T) {
	cases := []struct {
		name string
		a, b []string
		want []string
	}{
		{"overlap", []string{"d1", "d2", "d3"}, []string{"d2", "d3", "d4"}, []string{"d2", "d3"}},
		{"disjoint = empty", []string{"d1"}, []string{"d2"}, []string{}},
		{"empty a", []string{}, []string{"d1"}, []string{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := intersectDomainIDs(tc.a, tc.b)
			if got == nil {
				t.Fatalf("intersectDomainIDs must never return nil")
			}
			if len(got) != len(tc.want) {
				t.Fatalf("intersectDomainIDs(%v,%v) = %v, want %v", tc.a, tc.b, got, tc.want)
			}
			set := map[string]bool{}
			for _, x := range got {
				set[x] = true
			}
			for _, x := range tc.want {
				if !set[x] {
					t.Fatalf("intersectDomainIDs(%v,%v) = %v, missing %q", tc.a, tc.b, got, x)
				}
			}
		})
	}
}

// TestGetAllowedDomainIDs_KeyScopeClamp is the R3 regression net: a scoped API
// key owned by an admin (role grants all domains) must NOT resolve to nil
// ("all domains") on the no-domain_id aggregate path — it must clamp to the
// key's ScopedDomainIDs. This is the exact #119 / code-review-ultra Root-B leak.
func TestGetAllowedDomainIDs_KeyScopeClamp(t *testing.T) {
	s := &Server{}
	cases := []struct {
		name     string
		role     string
		keyScope []string
		wantNil  bool     // nil = unrestricted (all domains)
		wantSet  []string // when not nil
	}{
		{"session admin = all domains", auth.RoleAdmin, nil, true, nil},
		{"unscoped key admin = all domains", auth.RoleAdmin, []string{}, true, nil},
		{"scoped key admin clamps to key scope", auth.RoleAdmin, []string{"d1"}, false, []string{"d1"}},
		{"scoped key super_admin clamps too", auth.RoleSuperAdmin, []string{"d1", "d2"}, false, []string{"d1", "d2"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := s.getAllowedDomainIDs(scopeCtx(tc.role, tc.keyScope))
			if tc.wantNil {
				if got != nil {
					t.Fatalf("expected nil (all domains), got %v", got)
				}
				return
			}
			if len(got) != len(tc.wantSet) {
				t.Fatalf("getAllowedDomainIDs = %v, want %v", got, tc.wantSet)
			}
		})
	}
}

// TestResolveRoleScope is the ISO-1 regression net: a domain-scoped role
// (domain_admin) with nil/empty assigned domains must resolve to a non-nil
// EMPTY slice ("no access"), never nil ("all domains"). nil must be produced
// only for all-domains roles. This is the fail-open cross-tenant read where a
// domain_admin whose last domain was removed (incl. via ON DELETE CASCADE on
// domain deletion) silently inverted to full cross-tenant access.
func TestResolveRoleScope(t *testing.T) {
	// domain_admin with no domains: both nil and empty inputs → non-nil empty.
	for _, assigned := range [][]string{nil, {}} {
		got := resolveRoleScope(false, assigned)
		if got == nil {
			t.Fatalf("zero-domain domain_admin resolved to nil (== all domains); ISO-1 regression, input=%v", assigned)
		}
		if len(got) != 0 {
			t.Fatalf("zero-domain domain_admin scope = %v, want empty", got)
		}
	}
	// all-domains role → nil (the only legitimate unrestricted sentinel).
	if got := resolveRoleScope(true, nil); got != nil {
		t.Fatalf("all-domains role = %v, want nil (unrestricted)", got)
	}
	// domain_admin with assignments → passed through unchanged.
	got := resolveRoleScope(false, []string{"d1", "d2"})
	if len(got) != 2 {
		t.Fatalf("domain_admin scope = %v, want [d1 d2]", got)
	}
}

// TestTrustedForwardedIP is the MW-1 regression net: only X-Forwarded-For (which
// Traefik overwrites with the real connection peer) may set the client IP.
// X-Real-IP and True-Client-IP are client-spoofable on this deployment (Traefik
// does not manage them) and must NEVER be honored — chi's RealIP trusting
// True-Client-IP was the original forgery vector.
func TestTrustedForwardedIP(t *testing.T) {
	mk := func(h map[string]string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		for k, v := range h {
			r.Header.Set(k, v)
		}
		return r
	}
	cases := []struct {
		name    string
		headers map[string]string
		want    string
	}{
		{"XFF trusted", map[string]string{"X-Forwarded-For": "203.0.113.7"}, "203.0.113.7"},
		{"XFF leftmost entry", map[string]string{"X-Forwarded-For": "203.0.113.7, 10.0.0.1"}, "203.0.113.7"},
		{"True-Client-IP ignored", map[string]string{"True-Client-IP": "1.2.3.4"}, ""},
		{"X-Real-IP ignored", map[string]string{"X-Real-IP": "1.2.3.4"}, ""},
		{"spoof headers ignored; XFF wins", map[string]string{
			"True-Client-IP": "1.2.3.4", "X-Real-IP": "5.6.7.8", "X-Forwarded-For": "203.0.113.7",
		}, "203.0.113.7"},
		{"garbage XFF rejected", map[string]string{"X-Forwarded-For": "not-an-ip"}, ""},
		{"no forwarding headers", nil, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := trustedForwardedIP(mk(tc.headers)); got != tc.want {
				t.Fatalf("trustedForwardedIP(%v) = %q, want %q", tc.headers, got, tc.want)
			}
		})
	}
}

// TestRequireDomainAccess is the R1 regression net: the /domains/{domainID}
// choke point must 403 a key scoped to a different domain and pass one scoped to
// the requested domain — even though the owning role grants all domains.
func TestRequireDomainAccess(t *testing.T) {
	s := &Server{}
	cases := []struct {
		name        string
		keyScope    []string
		urlDomainID string
		wantStatus  int
	}{
		{"scoped key, in-scope domain → allowed", []string{"d1"}, "d1", http.StatusOK},
		{"scoped key, out-of-scope domain → 403", []string{"d1"}, "d2", http.StatusForbidden},
		{"unscoped key → allowed", []string{}, "d2", http.StatusOK},
		{"session (no key) → allowed", nil, "d2", http.StatusOK},
		{"missing domainID → 403", []string{"d1"}, "", http.StatusForbidden},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			nextCalled := false
			h := s.requireDomainAccess(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				nextCalled = true
				w.WriteHeader(http.StatusOK)
			}))

			r := httptest.NewRequest(http.MethodPost, "/api/v1/domains/"+tc.urlDomainID+"/verify", nil)
			ctx := scopeCtx(auth.RoleAdmin, tc.keyScope)
			rctx := chi.NewRouteContext()
			rctx.URLParams.Add("domainID", tc.urlDomainID)
			ctx = context.WithValue(ctx, chi.RouteCtxKey, rctx)
			r = r.WithContext(ctx)

			rr := httptest.NewRecorder()
			h.ServeHTTP(rr, r)

			if rr.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d", rr.Code, tc.wantStatus)
			}
			if wantAllowed := tc.wantStatus == http.StatusOK; nextCalled != wantAllowed {
				t.Fatalf("nextCalled = %v, want %v", nextCalled, wantAllowed)
			}
		})
	}
}

// A domain-scoped key must not reach super_admin routes, whoever owns it.
func TestRequireSuperAdmin_RefusesScopedKey(t *testing.T) {
	cases := []struct {
		name     string
		role     string
		keyScope []string // nil = session
		want     int
	}{
		{"session super_admin", auth.RoleSuperAdmin, nil, http.StatusOK},
		{"unscoped key super_admin", auth.RoleSuperAdmin, []string{}, http.StatusOK},
		{"scoped key super_admin", auth.RoleSuperAdmin, []string{"d1"}, http.StatusForbidden},
		{"scoped key admin", auth.RoleAdmin, []string{"d1"}, http.StatusForbidden},
		{"session admin", auth.RoleAdmin, nil, http.StatusForbidden},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := requireSuperAdmin()(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/admins", nil).WithContext(scopeCtx(tc.role, tc.keyScope)))
			if rec.Code != tc.want {
				t.Fatalf("status = %d, want %d", rec.Code, tc.want)
			}
			// The scope error comes first, whatever role the owner has.
			if got := strings.Contains(rec.Body.String(), "API_KEY_DOMAIN_SCOPE"); got != (len(tc.keyScope) > 0) {
				t.Errorf("scope error = %v, body %s", got, rec.Body.String())
			}
		})
	}
}

func TestScopeWithin(t *testing.T) {
	cases := []struct {
		child, parent []string
		want          bool
	}{
		{[]string{"d1"}, []string{"d1", "d2"}, true},
		{[]string{"d1", "d3"}, []string{"d1", "d2"}, false},
		{nil, []string{"d1"}, false}, // all domains
	}
	for _, tc := range cases {
		if got := scopeWithin(tc.child, tc.parent); got != tc.want {
			t.Errorf("scopeWithin(%v, %v) = %v, want %v", tc.child, tc.parent, got, tc.want)
		}
	}
}
