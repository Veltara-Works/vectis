//go:build integration

package api_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"github.com/Veltara-Works/vectis/internal/repository"
)

// signedIn reports whether a session cookie still works.
func signedIn(t *testing.T, env *testEnv, cookie string) bool {
	t.Helper()
	resp := env.doAs(t, cookie, "GET", "/api/v1/auth/me", "")
	resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

// keyWorks reports whether an API key is still accepted.
func keyWorks(t *testing.T, env *testEnv, key string) bool {
	t.Helper()
	saved := env.cookie
	env.cookie = ""
	defer func() { env.cookie = saved }()
	resp := env.doRequestWithHeader(t, "GET", "/api/v1/auth/me", "", "Authorization", "Bearer "+key)
	resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

// newSession returns the session cookie a response sets, "" if there is none.
func newSession(resp *http.Response) string {
	for _, c := range resp.Cookies() {
		if c.Name == "vectis_session" {
			return c.Value
		}
	}
	return ""
}

// resetLink creates a password reset link for an admin and returns its token.
func resetLink(t *testing.T, env *testEnv, adminID string) (token string, usable func() bool) {
	t.Helper()
	repo := repository.NewPasswordResetRepo(env.pool)
	token = fmt.Sprintf("reset-%d", time.Now().UnixNano())
	sum := sha256.Sum256([]byte(token))
	hash := hex.EncodeToString(sum[:])
	if _, err := repo.Create(context.Background(), adminID, hash, time.Hour); err != nil {
		t.Fatal(err)
	}
	return token, func() bool {
		t.Helper()
		found, err := repo.FindByHash(context.Background(), hash)
		if err != nil {
			t.Fatal(err)
		}
		return found != nil
	}
}

// Signing out ends this session only, also when Postgres doesn't list it.
func TestLogout_EndsThisSession(t *testing.T) {
	env := setupTestEnv(t)
	_, email := createAdmin(t, env, "admin")
	for _, listed := range []bool{true, false} {
		laptop, phone := loginCookie(t, env, email, subAdminPassword), loginCookie(t, env, email, subAdminPassword)
		if !listed {
			if _, err := env.pool.Exec(context.Background(), `DELETE FROM sessions WHERE admin_id = (SELECT id FROM admins WHERE email = $1)`, email); err != nil {
				t.Fatal(err)
			}
		}
		resp := env.doAs(t, laptop, "POST", "/api/v1/auth/logout", "")
		resp.Body.Close()
		if resp.StatusCode != 200 || signedIn(t, env, laptop) || !signedIn(t, env, phone) {
			t.Errorf("listed in Postgres %t: status %d, laptop signed in %t, phone %t; want 200, false, true",
				listed, resp.StatusCode, signedIn(t, env, laptop), signedIn(t, env, phone))
		}
	}
}

// A new password for another admin ends their sessions and reset links; their
// API keys end only when asked for.
func TestPasswordChange_SignsTheAdminOutEverywhere(t *testing.T) {
	env := setupTestEnv(t)
	id, email := createAdmin(t, env, "admin")
	laptop := loginCookie(t, env, email, subAdminPassword)
	// The laptop's session isn't listed in Postgres, as after a database restore.
	if _, err := env.pool.Exec(context.Background(), `DELETE FROM sessions WHERE admin_id = $1`, id); err != nil {
		t.Fatal(err)
	}
	phone := loginCookie(t, env, email, subAdminPassword)
	_, linkUsable := resetLink(t, env, id)
	own := env.adminID
	env.adminID = id // mintKey makes the key for this admin
	key, _ := mintKey(t, env, nil)
	env.adminID = own
	path := "/api/v1/admins/" + id

	// A refused change has no side effects.
	if status, code := statusAndCode(t, env.doRequest(t, "PATCH", path, `{"password":"short","revoke_api_keys":true}`)); status != 400 || code != "WEAK_PASSWORD" {
		t.Errorf("weak password: %d %s, want 400 WEAK_PASSWORD", status, code)
	}
	if !signedIn(t, env, phone) || !signedIn(t, env, laptop) || !keyWorks(t, env, key) || !linkUsable() {
		t.Fatal("a refused password change signed the admin out")
	}

	resp := env.doRequest(t, "PATCH", path, `{"password":"a-brand-new-password"}`)
	if newSession(resp) != "" {
		t.Error("changing somebody else's password must not touch your own session")
	}
	if data, _ := parseBody(t, resp)["data"].(map[string]any); resp.StatusCode != 200 || data["email"] != email || data["revoked_api_keys"] != nil {
		t.Errorf("change password: %d %v", resp.StatusCode, data)
	}
	if signedIn(t, env, phone) || signedIn(t, env, laptop) {
		t.Error("a session survived the password change")
	}
	if linkUsable() {
		t.Error("a reset link survived the password change")
	}
	if !keyWorks(t, env, key) {
		t.Error("the API key stopped working without revoke_api_keys")
	}
	if !signedIn(t, env, env.cookie) {
		t.Error("the acting admin was signed out")
	}

	// Keys alone: no password needed, and nobody is signed out.
	session := loginCookie(t, env, email, "a-brand-new-password")
	resp = env.doRequest(t, "PATCH", path, `{"revoke_api_keys":true}`)
	if data, _ := parseBody(t, resp)["data"].(map[string]any); resp.StatusCode != 200 || data["revoked_api_keys"] != float64(1) {
		t.Errorf("revoke keys: %d %v, want 1 key revoked", resp.StatusCode, data)
	}
	if keyWorks(t, env, key) {
		t.Error("the API key survived revoke_api_keys")
	}
	if !signedIn(t, env, session) {
		t.Error("revoking the keys signed the admin out")
	}

	// A new address ends the links sent to the old one, and nobody is signed out.
	_, linkUsable = resetLink(t, env, id)
	resp = env.doRequest(t, "PATCH", path, fmt.Sprintf(`{"email":"new-%s"}`, email))
	resp.Body.Close()
	if resp.StatusCode != 200 || linkUsable() || !signedIn(t, env, session) {
		t.Errorf("new address: status %d, link usable %v, signed in %v; want 200, false, true", resp.StatusCode, linkUsable(), signedIn(t, env, session))
	}
}

// Changing your own password keeps this browser signed in, with a new session:
// a copy of the old cookie is as dead as the other browsers.
func TestPasswordChange_OwnBrowserStaysSignedIn(t *testing.T) {
	env := setupTestEnv(t)
	other := env.cookie
	admin, err := repository.NewAdminRepo(env.pool).GetByID(context.Background(), env.adminID)
	if err != nil {
		t.Fatal(err)
	}
	this := loginCookie(t, env, admin.Email, "test-password")

	resp := env.doAs(t, this, "PATCH", "/api/v1/admins/"+env.adminID, `{"password":"a-brand-new-password","current_password":"test-password"}`)
	resp.Body.Close()
	renewed := newSession(resp)
	if resp.StatusCode != 200 || renewed == "" || !signedIn(t, env, renewed) {
		t.Fatalf("status %d, new session %q; want to stay signed in", resp.StatusCode, renewed)
	}
	if signedIn(t, env, this) || signedIn(t, env, other) {
		t.Error("an old session survived the password change")
	}

	// With an API key there is no browser to sign in.
	key, _ := mintKey(t, env, nil)
	env.cookie = ""
	resp = env.doRequestWithHeader(t, "PATCH", "/api/v1/admins/"+env.adminID, `{"password":"another-new-password","current_password":"a-brand-new-password"}`, "Authorization", "Bearer "+key)
	resp.Body.Close()
	if resp.StatusCode != 200 || newSession(resp) != "" {
		t.Errorf("with an API key: status %d, new session %q; want 200 and none", resp.StatusCode, newSession(resp))
	}
	if signedIn(t, env, renewed) {
		t.Error("the session survived the second password change")
	}
}

// Admins need their current password to change it, or the address that reset links go to.
func TestOwnPasswordAndAddressNeedTheCurrentPassword(t *testing.T) {
	env := setupTestEnv(t)
	address := fmt.Sprintf("me-%s@test.local", env.adminID[:8])
	patch := func(id, body string) (int, string) {
		return statusAndCode(t, env.doRequest(t, "PATCH", "/api/v1/admins/"+id, body))
	}
	expect := func(what string, status int, code string, wantStatus int, wantCode string) {
		t.Helper()
		if status != wantStatus || code != wantCode {
			t.Errorf("%s: got %d %s, want %d %s", what, status, code, wantStatus, wantCode)
		}
	}
	for _, change := range []string{`"password":"a-brand-new-password"`, fmt.Sprintf(`"email":%q`, address)} {
		status, code := patch(env.adminID, "{"+change+"}")
		expect(change, status, code, 400, "CURRENT_PASSWORD_REQUIRED")
		status, code = patch(env.adminID, "{"+change+`,"current_password":"wrong-password"}`)
		expect(change+" with a wrong password", status, code, 400, "CURRENT_PASSWORD_INVALID")
	}
	status, code := patch(env.adminID, `{"role":"super_admin"}`)
	expect("something else", status, code, 200, "")
	status, code = patch(env.adminID, fmt.Sprintf(`{"email":%q,"current_password":"test-password"}`, address))
	expect("address with the right password", status, code, 200, "")
	status, code = patch(env.adminID, fmt.Sprintf(`{"email":%q,"role":"super_admin"}`, address))
	expect("the same address again", status, code, 200, "")

	// Another admin's password doesn't need it.
	other, err := repository.NewAdminRepo(env.pool).Create(context.Background(), repository.AdminCreate{
		Email: "other-" + address, PasswordHash: "x", Role: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { env.pool.Exec(context.Background(), `DELETE FROM admins WHERE id = $1`, other.ID) })
	status, code = patch(other.ID, `{"password":"a-brand-new-password"}`)
	expect("another admin", status, code, 200, "")

	// Guessing ends after ten tries, even with the right password.
	for i := 0; i < 10; i++ {
		patch(env.adminID, `{"password":"a-brand-new-password","current_password":"wrong-password"}`)
	}
	status, code = patch(env.adminID, `{"password":"a-brand-new-password","current_password":"test-password"}`)
	expect("after ten wrong passwords", status, code, 429, "RATE_LIMITED")
}

func TestPasswordReset_SignsTheAdminOutEverywhere(t *testing.T) {
	env := setupTestEnv(t)
	token, _ := resetLink(t, env, env.adminID)
	_, secondUsable := resetLink(t, env, env.adminID)

	reset := func(password string) int {
		resp := env.doAs(t, "", "POST", "/api/v1/auth/reset-password", fmt.Sprintf(`{"token":%q,"new_password":%q}`, token, password))
		resp.Body.Close()
		return resp.StatusCode
	}
	if status := reset("short"); status != 400 || !signedIn(t, env, env.cookie) {
		t.Fatalf("weak password: status %d; want 400 and still signed in", status)
	}
	if status := reset("a-brand-new-password"); status != 200 {
		t.Fatalf("reset: status %d, want 200", status)
	}
	if signedIn(t, env, env.cookie) || secondUsable() {
		t.Error("a session or another reset link survived the reset")
	}
}

const dropMeanwhile = `DROP FUNCTION IF EXISTS test_meanwhile CASCADE;`

// meanwhile has the database run a statement in the middle of a request: right
// after event, for rows that meet condition. It replaces the previous one.
func meanwhile(t *testing.T, env *testEnv, event, condition, statement string) {
	t.Helper()
	exec := func(sql string) {
		t.Helper()
		if _, err := env.pool.Exec(context.Background(), sql); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { exec(dropMeanwhile) })
	exec(dropMeanwhile + fmt.Sprintf(`
		CREATE FUNCTION test_meanwhile() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN %s; RETURN NULL; END $$;
		CREATE TRIGGER test_meanwhile AFTER %s FOR EACH ROW WHEN (%s) EXECUTE FUNCTION test_meanwhile()`, statement, event, condition))
}

// If saving your own new password fails, this browser stays signed in.
func TestPasswordChange_FailedUpdateKeepsThisBrowserSignedIn(t *testing.T) {
	env := setupTestEnv(t)
	meanwhile(t, env, "UPDATE ON admins", "OLD.password_hash <> NEW.password_hash", `RAISE EXCEPTION 'test'`)
	resp := env.doRequest(t, "PATCH", "/api/v1/admins/"+env.adminID, `{"password":"a-brand-new-password","current_password":"test-password"}`)
	resp.Body.Close()
	if resp.StatusCode != 500 || !signedIn(t, env, newSession(resp)) {
		t.Errorf("status %d, new session %q; want 500 and still signed in", resp.StatusCode, newSession(resp))
	}
}

// A sign-in with the old password that is under way while the password changes
// gets no session.
func TestPasswordChange_EndsSignInsUnderWay(t *testing.T) {
	env := setupTestEnv(t)
	id, email := createAdmin(t, env, "admin")
	sessions := func() (n int) {
		t.Helper()
		if err := env.pool.QueryRow(context.Background(), `SELECT count(*) FROM sessions WHERE admin_id = $1`, id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	// The password changes after the sign-in has checked the old one.
	meanwhile(t, env, "INSERT ON sessions", "true", `UPDATE admins SET password_hash = 'changed' WHERE id = NEW.admin_id`)
	resp := env.doAs(t, "", "POST", "/api/v1/auth/login", fmt.Sprintf(`{"email":%q,"password":%q}`, email, subAdminPassword))
	if status, code := statusAndCode(t, resp); status != 401 || code != "INVALID_CREDENTIALS" || newSession(resp) != "" {
		t.Errorf("sign-in overtaken by a password change: %d %s, session %q; want 401 INVALID_CREDENTIALS and none", status, code, newSession(resp))
	}
	if n := sessions(); n != 0 {
		t.Errorf("%d sessions left after the refused sign-in, want 0", n)
	}

	// A session is created after the password change has ended the others.
	token, _ := resetLink(t, env, id)
	meanwhile(t, env, "UPDATE ON admins", "OLD.password_hash <> NEW.password_hash",
		`INSERT INTO sessions (id, admin_id, token_hash, expires_at) VALUES (gen_random_uuid(), NEW.id, 'late', now() + interval '1 day')`)
	for _, change := range []struct{ method, path, body string }{
		{"POST", "/api/v1/auth/reset-password", fmt.Sprintf(`{"token":%q,"new_password":"a-brand-new-password"}`, token)},
		{"PATCH", "/api/v1/admins/" + id, `{"password":"another-new-password"}`},
	} {
		resp := env.doRequest(t, change.method, change.path, change.body)
		resp.Body.Close()
		if n := sessions(); resp.StatusCode != 200 || n != 0 {
			t.Errorf("%s: status %d, %d sessions left; want 200 and 0", change.path, resp.StatusCode, n)
		}
	}
}

// totpCodes returns the three codes the server accepts now: for the previous,
// the current and the next period. It waits when this period is nearly over.
func totpCodes(t *testing.T, secret string) (codes [3]string) {
	t.Helper()
	if left := 30 - time.Now().Unix()%30; left < 10 {
		time.Sleep(time.Duration(left) * time.Second)
	}
	for i := range codes {
		code, err := totp.GenerateCode(secret, time.Now().Add(time.Duration(i-1)*30*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		codes[i] = code
	}
	return codes
}

// editSelf saves the seeded admin's unchanged role, which asks for a TOTP code.
func (e *testEnv) editSelf(t *testing.T, code string) (int, string) {
	t.Helper()
	return statusAndCode(t, e.doRequest(t, "PATCH", "/api/v1/admins/"+e.adminID, fmt.Sprintf(`{"role":"super_admin","totp_code":%q}`, code)))
}

func (e *testEnv) disableTOTP(t *testing.T, code string) (int, string) {
	t.Helper()
	return statusAndCode(t, e.doRequest(t, "DELETE", "/api/v1/auth/totp", fmt.Sprintf(`{"code":%q}`, code)))
}

// A code works once, whichever step it was used for.
func TestTOTP_CodeWorksOnceAcrossSteps(t *testing.T) {
	env := setupTestEnv(t)
	secret := enrolTOTP(t, env)
	pending := env.startTOTP(t)
	codes := totpCodes(t, secret)
	expect := func(step string, status int, code string, wantStatus int, wantCode string) {
		t.Helper()
		if status != wantStatus || code != wantCode {
			t.Errorf("%s: %d %s, want %d %s", step, status, code, wantStatus, wantCode)
		}
	}

	status, code := env.finishTOTP(t, pending, codes[0])
	expect("sign in", status, code, 200, "")
	for _, again := range []string{codes[0], codes[0] + " ", "\t" + codes[0]} {
		status, code = env.editSelf(t, again)
		expect(fmt.Sprintf("edit with the code used to sign in (%q)", again), status, code, 401, "TOTP_INVALID")
		status, code = env.disableTOTP(t, again)
		expect(fmt.Sprintf("disable with the code used to sign in (%q)", again), status, code, 401, "TOTP_INVALID")
	}
	status, code = env.editSelf(t, "")
	expect("edit without a code", status, code, 400, "TOTP_REQUIRED")

	// A request refused for another reason doesn't use up its code.
	status, code = statusAndCode(t, env.doRequest(t, "PATCH", "/api/v1/admins/"+env.adminID, fmt.Sprintf(`{"password":"short","totp_code":%q}`, codes[1])))
	expect("weak password", status, code, 400, "WEAK_PASSWORD")
	status, code = env.editSelf(t, codes[1])
	expect("edit with the next code", status, code, 200, "")
	status, code = env.disableTOTP(t, codes[1])
	expect("disable with the code used to edit", status, code, 401, "TOTP_INVALID")
	status, code = env.disableTOTP(t, codes[2])
	expect("disable with a fresh code", status, code, 200, "")
}

// The steps that decide who has access ask an admin with TOTP for a code, in the
// dashboard and with an API key.
func TestTOTP_AskedWhenAccessChanges(t *testing.T) {
	type fields map[string]any
	newAdmin := fmt.Sprintf("new-%d@example.com", time.Now().UnixNano())
	for _, step := range []struct {
		name, method, path string // OTHER, SELF and TOKEN stand for IDs
		body               fields
		wrongPath          string // refused for a reason of its own
		wrongBody          fields
		wrongCode          string
		count              string // counts what the step changes
		change             int
	}{
		{
			"add an admin", "POST", "/api/v1/admins", fields{"email": newAdmin, "password": "a-good-password"},
			"/api/v1/admins", fields{"email": newAdmin, "password": "short"}, "WEAK_PASSWORD",
			`SELECT count(*) FROM admins WHERE email = '` + newAdmin + `'`, 1,
		},
		{
			"delete an admin", "DELETE", "/api/v1/admins/OTHER", nil,
			"/api/v1/admins/SELF", nil, "CANNOT_DELETE_SELF",
			`SELECT count(*) FROM admins WHERE id = 'OTHER'`, -1,
		},
		{
			"create an API key", "POST", "/api/v1/api-keys", fields{"name": "new"},
			"/api/v1/api-keys", fields{"rate_limit": 10}, "MISSING_FIELDS",
			`SELECT count(*) FROM api_keys WHERE admin_id = 'SELF'`, 1,
		},
		{
			// A new token replaces the active one, so a refused request must leave that alone.
			"create a SCIM token", "POST", "/api/v1/scim-tokens", fields{"expires_in_days": 30},
			"", nil, "",
			`SELECT count(*) FROM scim_tokens WHERE id = 'TOKEN' AND active`, -1,
		},
	} {
		t.Run(step.name, func(t *testing.T) {
			env := setupTestEnv(t)
			mock := activateLicenseWithFeatures(t, env, "scim")
			defer mock.Close()
			defer deactivateLicense(t, env)
			other, _ := createAdmin(t, env, "admin")
			_, token := insertSCIMToken(t, env, true, nil)
			key, _ := mintKey(t, env, nil)
			ids := strings.NewReplacer("OTHER", other, "SELF", env.adminID, "TOKEN", token)

			send := func(path string, body fields, code, apiKey string) (int, string) {
				t.Helper()
				raw := ""
				if len(body) > 0 || code != "" {
					all := fields{}
					maps.Copy(all, body)
					if code != "" {
						all["totp_code"] = code
					}
					encoded, err := json.Marshal(all)
					if err != nil {
						t.Fatal(err)
					}
					raw = string(encoded)
				}
				req := httptest.NewRequest(step.method, ids.Replace(path), strings.NewReader(raw))
				req.Header.Set("X-Confirm-Delete", "true")
				if apiKey != "" {
					req.Header.Set("Authorization", "Bearer "+apiKey)
				} else {
					req.AddCookie(&http.Cookie{Name: "vectis_session", Value: env.cookie})
				}
				w := httptest.NewRecorder()
				env.handler.ServeHTTP(w, req)
				return statusAndCode(t, w.Result())
			}
			count := func() (n int) {
				t.Helper()
				if err := env.pool.QueryRow(context.Background(), ids.Replace(step.count)).Scan(&n); err != nil {
					t.Fatal(err)
				}
				return n
			}

			codes := totpCodes(t, enrolTOTP(t, env))
			if status, code := env.finishTOTP(t, env.startTOTP(t), codes[0]); status != 200 {
				t.Fatalf("sign in: %d %s, want 200", status, code)
			}
			before := count()
			for _, tc := range []struct {
				name, code, key string
				wantStatus      int
				wantCode        string
			}{
				{"no code", "", "", 400, "TOTP_REQUIRED"},
				{"API key, no code", "", key, 400, "TOTP_REQUIRED"},
				{"the code used to sign in", codes[0], "", 401, "TOTP_INVALID"},
				{"API key, the code used to sign in", codes[0], key, 401, "TOTP_INVALID"},
			} {
				if status, code := send(step.path, step.body, tc.code, tc.key); status != tc.wantStatus || code != tc.wantCode {
					t.Errorf("%s: %d %s, want %d %s", tc.name, status, code, tc.wantStatus, tc.wantCode)
				}
			}
			if step.wrongCode != "" {
				if status, code := send(step.wrongPath, step.wrongBody, codes[1], ""); status != 400 || code != step.wrongCode {
					t.Errorf("refused for another reason: %d %s, want 400 %s", status, code, step.wrongCode)
				}
			}
			if n := count(); n != before {
				t.Errorf("refused requests changed the count from %d to %d", before, n)
			}

			if status, code := send(step.path, step.body, codes[1], ""); status >= 300 {
				t.Errorf("with a fresh code: %d %s, want success", status, code)
			}
			if n := count(); n != before+step.change {
				t.Errorf("count after the step: %d, want %d", n, before+step.change)
			}
		})
	}
}

// Ten wrong codes block the steps of a signed-in admin, but not signing in.
func TestTOTP_WrongCodesAreLimited(t *testing.T) {
	env := setupTestEnv(t)
	secret := enrolTOTP(t, env)
	codes := totpCodes(t, secret)
	wrong := "000000"
	for wrong == codes[0] || wrong == codes[1] || wrong == codes[2] {
		wrong = fmt.Sprintf("%06d", time.Now().UnixNano()%1000000)
	}

	// A right code starts the count again.
	for i := 0; i < 9; i++ {
		if status, code := env.editSelf(t, wrong); status != 401 || code != "TOTP_INVALID" {
			t.Fatalf("wrong code %d: %d %s, want 401 TOTP_INVALID", i+1, status, code)
		}
	}
	if status, code := env.editSelf(t, codes[2]); status != 200 {
		t.Fatalf("right code after nine wrong ones: %d %s, want 200", status, code)
	}

	for i := 0; i < 10; i++ {
		step := env.editSelf
		if i%2 == 1 {
			step = env.disableTOTP // the steps share one count
		}
		if status, code := step(t, wrong); status != 401 || code != "TOTP_INVALID" {
			t.Fatalf("wrong code %d: %d %s, want 401 TOTP_INVALID", i+1, status, code)
		}
	}
	codes = totpCodes(t, secret)
	if status, code := env.editSelf(t, codes[1]); status != 429 || code != "RATE_LIMITED" {
		t.Errorf("edit after ten wrong codes: %d %s, want 429 RATE_LIMITED", status, code)
	}
	if status, code := env.disableTOTP(t, codes[1]); status != 429 || code != "RATE_LIMITED" {
		t.Errorf("disable after ten wrong codes: %d %s, want 429 RATE_LIMITED", status, code)
	}
	if status, code := env.finishTOTP(t, env.startTOTP(t), codes[1]); status != 200 {
		t.Errorf("sign in after ten wrong codes elsewhere: %d %s, want 200", status, code)
	}

	var logged int
	if err := env.pool.QueryRow(context.Background(),
		`SELECT count(*) FROM audit_log WHERE admin_id = $1 AND action = 'auth.totp.check' AND details->>'success' = 'false'`,
		env.adminID).Scan(&logged); err != nil || logged != 19 {
		t.Errorf("audit log has %d wrong codes (%v), want 19", logged, err)
	}
}

// A sign-in that got past the password but not yet past the code belongs to the
// old password.
func TestPasswordChange_EndsPendingSignIn(t *testing.T) {
	env := setupTestEnv(t)
	secret := enrolTOTP(t, env)
	pending := env.startTOTP(t)
	codes := totpCodes(t, secret)
	resp := env.doRequest(t, "PATCH", "/api/v1/admins/"+env.adminID, fmt.Sprintf(`{"password":"a-brand-new-password","current_password":"test-password","totp_code":%q}`, codes[1]))
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("change password: status %d, want 200", resp.StatusCode)
	}
	if status, code := env.finishTOTP(t, pending, codes[2]); status != 401 || code != "TOTP_SESSION_INVALID" {
		t.Errorf("finish the old sign-in: %d %s, want 401 TOTP_SESSION_INVALID", status, code)
	}
}
