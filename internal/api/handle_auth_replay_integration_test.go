//go:build integration

package api_test

import (
	"context"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"github.com/Veltara-Works/vectis/internal/auth"
	"github.com/Veltara-Works/vectis/internal/repository"
)

// TestTOTPCodeReplayRejected proves a TOTP code accepted once cannot be replayed
// within the validation skew window (#116/166). It drives the real two-step
// /auth/login flow against live Valkey: a code that succeeds on first
// presentation must be rejected on a second presentation through a fresh TOTP
// session. Mirrors the SAML assertion-replay integration test — the replay
// cache, not the validator, is what must reject the second use.
//
// Real-envelope: the code is generated from the same encrypted secret the server
// validates against, via a TOTPManager keyed identically to the server's
// (CookieSecret + Hostname from setupTestEnv).
func TestTOTPCodeReplayRejected(t *testing.T) {
	env := setupTestEnv(t)
	secret := enrolTOTP(t, env)

	// Generate one code and use the SAME string for both presentations, so the
	// replay is rejected by the used-code cache rather than by the code simply
	// having rolled to a new period.
	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatalf("generate TOTP code: %v", err)
	}

	// First presentation — must succeed.
	if status, _ := env.finishTOTP(t, env.startTOTP(t), code); status != http.StatusOK {
		t.Fatalf("first TOTP presentation: status %d, want 200", status)
	}

	// Second presentation of the SAME code through a fresh session — must be
	// rejected as a replay. The validator ignores spaces around a code, so a
	// code with one is the same code too.
	for _, again := range []string{code, code + " "} {
		if status, errCode := env.finishTOTP(t, env.startTOTP(t), again); status != http.StatusUnauthorized || errCode != "TOTP_INVALID" {
			t.Fatalf("replayed TOTP code %q: %d %s, want 401 TOTP_INVALID", again, status, errCode)
		}
	}
}

// enrolTOTP turns TOTP on for the seeded admin and returns the secret to
// generate codes from.
func enrolTOTP(t *testing.T, env *testEnv) (secret string) {
	t.Helper()
	// The manager key must match api.New's (auth.NewTOTPManager(cfg.CookieSecret,
	// cfg.Hostname)) so the encrypted secret stored here decrypts under the
	// server's manager.
	tm := auth.NewTOTPManager("test-secret-32-chars-minimum-1234", "test.example.com")
	encSecret, provURI, err := tm.GenerateSecret("totp-replay@example.com")
	if err != nil {
		t.Fatalf("generate TOTP secret: %v", err)
	}

	// Pull the base32 secret out of the otpauth:// provisioning URI so we can
	// mint live codes the server will accept.
	u, err := url.Parse(provURI)
	if err != nil {
		t.Fatalf("parse provisioning URI: %v", err)
	}
	if secret = u.Query().Get("secret"); secret == "" {
		t.Fatal("provisioning URI carried no secret")
	}

	enabled := true
	if _, err := repository.NewAdminRepo(env.pool).Update(context.Background(), env.adminID, repository.AdminUpdate{
		TOTPSecret:  &encSecret,
		TOTPEnabled: &enabled,
	}); err != nil {
		t.Fatalf("enable TOTP on admin: %v", err)
	}
	return secret
}

// startTOTP runs login step 1 (password) for the seeded admin and returns the
// pending TOTP session token the second step needs.
func (e *testEnv) startTOTP(t *testing.T) string {
	t.Helper()
	admin, err := repository.NewAdminRepo(e.pool).GetByID(context.Background(), e.adminID)
	if err != nil || admin == nil {
		t.Fatalf("load seeded admin: %v", err)
	}
	resp := e.doRequest(t, "POST", "/api/v1/auth/login", `{"email":"`+admin.Email+`","password":"test-password"}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login step 1: status %d, want 200", resp.StatusCode)
	}
	data, _ := parseBody(t, resp)["data"].(map[string]any)
	sess, _ := data["totp_session"].(string)
	if data["requires_totp"] != true || sess == "" {
		t.Fatalf("login step 1: %v, want requires_totp and a totp_session", data)
	}
	return sess
}

// finishTOTP runs login step 2 and returns the status and the error code.
func (e *testEnv) finishTOTP(t *testing.T, session, code string) (int, string) {
	t.Helper()
	return statusAndCode(t, e.doRequest(t, "POST", "/api/v1/auth/login",
		`{"totp_session":"`+session+`","totp_code":"`+code+`"}`))
}

func statusAndCode(t *testing.T, resp *http.Response) (int, string) {
	t.Helper()
	errObj, _ := parseBody(t, resp)["error"].(map[string]any)
	code, _ := errObj["code"].(string)
	return resp.StatusCode, code
}

// TestLoginUnknownEmailRateLimited proves the per-email rate limiter applies to
// UNKNOWN accounts too (#179 hardening): without it, only real accounts could
// hit a 429 while unknown emails returned 401 indefinitely, so the 429 itself
// leaked which emails are real. An unknown email must start at 401 and flip to
// 429 once the per-email window is exhausted — identical to a real account.
//
// Uses a dedicated X-Forwarded-For IP so the per-IP limit (20/5m) can't trip
// first and mask the per-email limit (10/15m).
func TestLoginUnknownEmailRateLimited(t *testing.T) {
	env := setupTestEnv(t)
	const ip = "203.0.113.77" // unique to this test
	body := `{"email":"no-such-admin-12345@example.com","password":"wrong"}`

	saw401, saw429 := false, false
	for i := 0; i < 15; i++ { // per-email limit is 10/15m; per-IP is 20/5m
		resp := env.doRequestWithHeader(t, "POST", "/api/v1/auth/login", body, "X-Forwarded-For", ip)
		switch resp.StatusCode {
		case http.StatusUnauthorized:
			saw401 = true
		case http.StatusTooManyRequests:
			saw429 = true
		}
		resp.Body.Close()
		if saw429 {
			break
		}
	}
	if !saw401 {
		t.Error("expected an initial 401 for the unknown email (before the limit)")
	}
	if !saw429 {
		t.Fatal("unknown email never hit 429 — its 429/401 behaviour still differs from a real account (enumeration oracle)")
	}
}
