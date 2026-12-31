package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/valkey-io/valkey-go"

	"github.com/Veltara-Works/vectis/internal/auth"
	"github.com/Veltara-Works/vectis/internal/ratelimit"
	"github.com/Veltara-Works/vectis/internal/repository"
)

// sessionCookieName is the HMAC-signed session cookie set on login and cleared
// on logout. ADR-020 (signed cookies); the value is "token.signature".
const sessionCookieName = "vectis_session"

// setSessionCookie writes the signed session cookie with the standard security
// attributes (HttpOnly, Secure, SameSite=Strict). expires matches the
// server-side session lifetime. Shared by password, OIDC, and SAML login.
func (s *Server) setSessionCookie(w http.ResponseWriter, token string, expires time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    s.sessions.SignToken(token),
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
		Expires:  expires,
	})
}

// clearSessionCookie expires the session cookie using the same attributes as
// setSessionCookie — the browser only overwrites a cookie when they match.
func clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
}

// Credential-endpoint rate limits. chi's Throttle on the login route is a
// concurrency ceiling, not a rate limiter — it does nothing to stop sequential
// password/TOTP guessing. These Valkey-backed fixed windows bound brute force:
//   - per-IP: caps total /auth/login calls (step-1 password + step-2 TOTP)
//     from one address, so credential spray across accounts is bounded.
//   - per-email: caps attempts against a single account, keyed by the SUBMITTED
//     email (not the resolved admin ID) and applied to known and unknown emails
//     alike — so the 429 can't double as an account-existence oracle — which
//     also stops a distributed attacker grinding one account from many IPs.
//
// Limits are generous enough that a human admin (who logs in rarely) never
// trips them, but tight enough that brute force is impractical. All checks
// fail-OPEN on a Valkey error so an infra blip never locks out logins.
const (
	loginIPRateLimit    = 20
	loginIPRateWindow   = 5 * time.Minute
	loginAcctRateLimit  = 10
	loginAcctRateWindow = 15 * time.Minute
	totpAcctRateLimit   = 10
	totpAcctRateWindow  = 15 * time.Minute
)

// totpInvalidMsg covers a wrong and an already used code alike.
const totpInvalidMsg = "This code is wrong or was already used. Wait for the next code in your authenticator app and try again."

// totpActionLimitKey counts wrong codes for steps an admin takes while signed
// in. Kept apart from the login count: reaching this limit must not keep the
// admin from signing in.
func totpActionLimitKey(adminID string) string { return "ratelimit:totp:" + adminID }

// loginEmailKey derives a stable, privacy-preserving Valkey key fragment for a
// submitted login email: lowercased and trimmed so case/whitespace variants
// share one bucket (an attacker can't multiply their budget with casing games),
// then SHA-256 hex so the raw address is never stored in Valkey.
func loginEmailKey(email string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(email))))
	return hex.EncodeToString(sum[:])
}

// rateLimitOK records one hit against key's fixed window and, when the window
// is exhausted, writes a 429 with Retry-After and returns false. On a limiter
// (Valkey) error it logs and returns true — fail-open, so a Valkey outage can
// never lock admins out of their own panel. errCode is the API error code
// surfaced to the client.
func (s *Server) rateLimitOK(w http.ResponseWriter, r *http.Request, key string, limit int, window time.Duration, errCode string) bool {
	res, err := ratelimit.Allow(r.Context(), s.vk, key, limit, window)
	if err != nil {
		s.logger.Warn("rate-limit check failed; allowing (fail-open)", "key", key, "error", err)
		return true
	}
	if !res.Allowed {
		retry := ratelimit.RetryAfter(r.Context(), s.vk, key, window)
		w.Header().Set("Retry-After", strconv.Itoa(int(retry.Seconds())))
		respondError(w, r, http.StatusTooManyRequests, errCode, "Too many attempts; please try again later")
		return false
	}
	return true
}

type loginRequest struct {
	Email       string `json:"email"`
	Password    string `json:"password"`
	TOTPSession string `json:"totp_session,omitempty"`
	TOTPCode    string `json:"totp_code,omitempty"`
}

type loginResponse struct {
	Admin     adminProfile `json:"admin"`
	SessionID string       `json:"session_id"`
	ExpiresAt time.Time    `json:"expires_at"`
}

type totpRequiredResponse struct {
	RequiresTOTP bool   `json:"requires_totp"`
	TOTPSession  string `json:"totp_session"`
}

type adminProfile struct {
	ID           string     `json:"id"`
	Email        string     `json:"email"`
	Role         string     `json:"role"`
	TOTPEnabled  bool       `json:"totp_enabled"`
	OIDCProvider *string    `json:"oidc_provider,omitempty"`
	SAMLProvider *string    `json:"saml_provider,omitempty"`
	LastLoginAt  *time.Time `json:"last_login_at,omitempty"`
	// Tier + Features expose just enough license state for the admin UI to
	// render tier-aware affordances (e.g. priority-support link in the
	// account menu). The full /api/v1/license endpoint stays super_admin-
	// only because it returns sensitive subscription identifiers.
	Tier     string   `json:"tier"`
	Features []string `json:"features"`
	// WebmailURL is empty when webmail is switched off in config.yaml.
	WebmailURL string `json:"webmail_url,omitempty"`
}

type totpSetupResponse struct {
	ProvisioningURI string `json:"provisioning_uri"`
}

type totpVerifyRequest struct {
	Code string `json:"code"`
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	if err := decodeJSON(r, &req); err != nil {
		respondError(w, r, http.StatusBadRequest, "INVALID_JSON", "Invalid JSON request body")
		return
	}

	// Per-IP brute-force bound. Applied to every /auth/login call (covers both
	// the password step and the TOTP step below), so an attacker spraying
	// credentials from one address is cut off regardless of which account or
	// step they target.
	if !s.rateLimitOK(w, r, "ratelimit:login:ip:"+clientIP(r), loginIPRateLimit, loginIPRateWindow, "RATE_LIMITED") {
		return
	}

	// Step 2: TOTP verification (second call with totp_session + totp_code).
	if req.TOTPSession != "" && req.TOTPCode != "" {
		s.completeTOTPLogin(w, r, req.TOTPSession, req.TOTPCode)
		return
	}

	if req.Email == "" || req.Password == "" {
		respondError(w, r, http.StatusBadRequest, "MISSING_FIELDS", "Email and password are required")
		return
	}

	// Per-email brute-force bound, keyed by a hash of the submitted email and
	// applied BEFORE the admin lookup so it covers existing and unknown emails
	// identically. A limiter keyed by the resolved admin ID would only ever trip
	// for real accounts, making its 429 an account-existence oracle that defeats
	// the timing equalization below (#179). Checked before the lookup, it also
	// sheds the DB query and (expensive) Argon2id verify under attack.
	if !s.rateLimitOK(w, r, "ratelimit:login:email:"+loginEmailKey(req.Email), loginAcctRateLimit, loginAcctRateWindow, "RATE_LIMITED") {
		return
	}

	// Look up admin.
	admin, err := s.admins.GetByEmail(r.Context(), req.Email)
	if err != nil {
		s.logger.Error("login lookup failed", "error", err)
		respondError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Internal server error")
		return
	}
	if admin == nil {
		// Equalize timing with the known-account path: run the same Argon2id
		// work a real password verify would before returning the identical
		// generic error, so response latency doesn't reveal whether the email
		// maps to a real admin (user enumeration, #179).
		auth.VerifyDummyPassword(req.Password)
		respondError(w, r, http.StatusUnauthorized, "INVALID_CREDENTIALS", "Invalid email or password")
		return
	}

	// Verify password.
	ok, err := auth.VerifyPassword(req.Password, admin.PasswordHash)
	if err != nil || !ok {
		// Log the attempt for audit — DETACHED (background context, fire-and-
		// forget). A synchronous INSERT here (present only on the known-account
		// branch) added a measurable latency asymmetry vs the unknown-account
		// branch, partially undoing the VerifyDummyPassword timing equalization
		// and reopening user enumeration (AUTH-1). Detaching removes the
		// differential and matches the reset path.
		adminID := admin.ID
		ip := clientIP(r)
		go func() {
			// Bound the detached write so a slow/unreachable Postgres can't leave
			// this goroutine (and its DB conn) hanging indefinitely, nor let them
			// pile up under a distributed login flood. Mirrors the reset path.
			bg, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			s.audit.Log(bg, &adminID, "auth.login", "admin", &adminID,
				map[string]any{"success": false, "ip": ip, "totp_used": false}, &ip)
		}()
		respondError(w, r, http.StatusUnauthorized, "INVALID_CREDENTIALS", "Invalid email or password")
		return
	}

	// If TOTP is enabled, return a temporary session token and require step 2.
	if admin.TOTPEnabled && admin.TOTPSecret != nil {
		totpSession, err := s.createTOTPSession(r.Context(), admin)
		if err != nil {
			s.logger.Error("create TOTP session failed", "error", err)
			respondError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to create TOTP session")
			return
		}
		respond(w, r, http.StatusOK, totpRequiredResponse{
			RequiresTOTP: true,
			TOTPSession:  totpSession,
		})
		return
	}

	// No TOTP — complete login directly.
	s.completeLogin(w, r, admin, false)
}

// completeTOTPLogin handles the second step of the login flow when TOTP is required.
func (s *Server) completeTOTPLogin(w http.ResponseWriter, r *http.Request, totpSession, totpCode string) {
	pending, err := s.getTOTPSession(r.Context(), totpSession)
	if err != nil {
		respondError(w, r, http.StatusUnauthorized, "TOTP_SESSION_INVALID", "TOTP session expired or invalid")
		return
	}

	// Delete the TOTP session immediately (single-use).
	s.deleteTOTPSession(r.Context(), totpSession)

	adminID, _, _ := strings.Cut(pending, ":")
	admin, err := s.admins.GetByID(r.Context(), adminID)
	if err != nil || admin == nil {
		respondError(w, r, http.StatusUnauthorized, "INVALID_CREDENTIALS", "Invalid email or password")
		return
	}
	if pending != totpSessionValue(admin) { // the password was changed in between
		respondError(w, r, http.StatusUnauthorized, "TOTP_SESSION_INVALID", "TOTP session expired or invalid")
		return
	}

	if admin.TOTPSecret == nil {
		respondError(w, r, http.StatusBadRequest, "TOTP_NOT_CONFIGURED", "TOTP is not configured for this account")
		return
	}

	// Per-account bound, keyed by admin ID. The per-IP login limit already caps
	// codes guessed from one address; this stops a distributed attacker (who
	// holds the password) from grinding the 6-digit code space within the
	// validation skew window across many IPs.
	if !s.acceptTOTPCode(w, r, admin, totpCode, "ratelimit:login:totp:"+admin.ID, "auth.login") {
		return
	}

	s.completeLogin(w, r, admin, true)
}

// acceptTOTPCode checks a TOTP code for every step that asks for one: signing
// in, the steps in requireTOTPIfEnabled, turning TOTP off. limitKey allows
// totpAcctRateLimit wrong codes per window, and a code works once, whichever step
// it was used for. When it returns false, the response has been written and a
// wrong code is in the audit log under auditAction.
func (s *Server) acceptTOTPCode(w http.ResponseWriter, r *http.Request, admin *repository.Admin, code, limitKey, auditAction string) bool {
	if !s.rateLimitOK(w, r, limitKey, totpAcctRateLimit, totpAcctRateWindow, "RATE_LIMITED") {
		return false
	}

	// The validator ignores spaces around a code, so the used-code cache must
	// too: "123456 " is the same code as "123456".
	code = strings.TrimSpace(code)
	failure := ""
	if valid, err := s.totpManager.ValidateCodeWithSkew(*admin.TOTPSecret, code); err != nil || !valid {
		failure = "totp_failed"
	} else {
		// Guard against replay within the validation skew window. A TOTP code
		// stays valid for period*(2*skew+1) = 90s, long enough for a code sniffed
		// off the wire (or read from a logged request) to be re-presented even
		// under the rate limit above. Fails closed on a Valkey error (matching
		// the SAML assertion-replay guard).
		fresh, err := s.claimTOTPCode(r.Context(), admin.ID, code)
		if err != nil {
			s.logger.Error("TOTP replay-cache check failed; rejecting (fail-closed)", "error", err)
			respondError(w, r, http.StatusUnauthorized, "TOTP_INVALID", totpInvalidMsg)
			return false
		}
		if !fresh {
			failure = "totp_replay"
		}
	}
	if failure != "" {
		ip := clientIP(r)
		s.audit.Log(r.Context(), &admin.ID, auditAction, "admin", &admin.ID,
			map[string]any{"success": false, "ip": ip, "totp_used": true, failure: true}, &ip)
		respondError(w, r, http.StatusUnauthorized, "TOTP_INVALID", totpInvalidMsg)
		return false
	}

	if err := ratelimit.Reset(r.Context(), s.vk, limitKey); err != nil {
		s.logger.Warn("reset TOTP attempt count failed", "error", err)
	}
	return true
}

// endLateSignIns runs after a new password has been saved. Sessions are ended
// before that, so that nothing changes if it fails; this catches a sign-in with
// the old password that finished in between (see also completeLogin).
func (s *Server) endLateSignIns(ctx context.Context, adminID string) {
	if err := s.sessions.DeleteAllSessions(ctx, adminID); err != nil {
		s.logger.Error("end sessions after password change failed", "error", err, "admin_id", adminID)
	}
}

// completeLogin creates a session, sets the cookie, and logs the audit event.
func (s *Server) completeLogin(w http.ResponseWriter, r *http.Request, admin *repository.Admin, totpUsed bool) {
	// Create session.
	token, session, err := s.sessions.CreateSession(r.Context(), admin.ID, clientIP(r), r.UserAgent())
	if err != nil {
		s.logger.Error("create session failed", "error", err)
		respondError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to create session")
		return
	}

	// A new password ends all sessions, but not one created just after that by a
	// sign-in that had already checked the old password.
	if now, err := s.admins.GetByID(r.Context(), admin.ID); err != nil || now == nil || now.PasswordHash != admin.PasswordHash {
		if err := s.sessions.DeleteSession(r.Context(), token); err != nil {
			s.logger.Error("end session of a sign-in with an old password failed", "error", err, "admin_id", admin.ID)
		}
		respondError(w, r, http.StatusUnauthorized, "INVALID_CREDENTIALS", "Invalid email or password")
		return
	}

	// Update last login.
	s.admins.UpdateLastLogin(r.Context(), admin.ID)

	// Set HMAC-signed session cookie (token value per ADR-020 / Spec B.6).
	s.setSessionCookie(w, token, session.ExpiresAt)

	// Audit log.
	ip := clientIP(r)
	s.audit.Log(r.Context(), &admin.ID, "auth.login", "admin", &admin.ID,
		map[string]any{"success": true, "ip": ip, "totp_used": totpUsed}, &ip)

	respond(w, r, http.StatusOK, loginResponse{
		Admin: adminProfile{
			ID:           admin.ID,
			Email:        admin.Email,
			Role:         admin.Role,
			TOTPEnabled:  admin.TOTPEnabled,
			OIDCProvider: admin.OIDCProvider,
			LastLoginAt:  admin.LastLoginAt,
		},
		SessionID: session.ID,
		ExpiresAt: session.ExpiresAt,
	})
}

// handleTOTPSetup generates a TOTP secret for the authenticated admin.
// The secret is stored encrypted but totp_enabled remains false until verified.
func (s *Server) handleTOTPSetup(w http.ResponseWriter, r *http.Request) {
	adminID := getAdminID(r.Context())

	admin, err := s.admins.GetByID(r.Context(), adminID)
	if err != nil || admin == nil {
		respondError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to retrieve admin")
		return
	}

	if admin.TOTPEnabled {
		respondError(w, r, http.StatusConflict, "TOTP_ALREADY_ENABLED", "TOTP is already enabled; disable it first")
		return
	}

	encryptedSecret, provisioningURI, err := s.totpManager.GenerateSecret(admin.Email)
	if err != nil {
		s.logger.Error("TOTP generate failed", "error", err)
		respondError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to generate TOTP secret")
		return
	}

	// Store the encrypted secret with totp_enabled=false (enrolment started, not completed).
	enabled := false
	_, err = s.admins.Update(r.Context(), adminID, repository.AdminUpdate{
		TOTPSecret:  &encryptedSecret,
		TOTPEnabled: &enabled,
	})
	if err != nil {
		s.logger.Error("TOTP store secret failed", "error", err)
		respondError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to store TOTP secret")
		return
	}

	s.audit.Log(r.Context(), &adminID, "auth.totp.setup", "admin", &adminID, nil, nil)

	respond(w, r, http.StatusOK, totpSetupResponse{
		ProvisioningURI: provisioningURI,
	})
}

// handleTOTPVerify verifies a TOTP code and enables MFA for the admin.
func (s *Server) handleTOTPVerify(w http.ResponseWriter, r *http.Request) {
	adminID := getAdminID(r.Context())

	var req totpVerifyRequest
	if err := decodeJSON(r, &req); err != nil {
		respondError(w, r, http.StatusBadRequest, "INVALID_JSON", "Invalid JSON request body")
		return
	}
	if req.Code == "" {
		respondError(w, r, http.StatusBadRequest, "MISSING_FIELDS", "TOTP code is required")
		return
	}

	admin, err := s.admins.GetByID(r.Context(), adminID)
	if err != nil || admin == nil {
		respondError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to retrieve admin")
		return
	}

	if admin.TOTPSecret == nil {
		respondError(w, r, http.StatusBadRequest, "TOTP_NOT_CONFIGURED", "Call POST /auth/totp/setup first")
		return
	}

	if admin.TOTPEnabled {
		respondError(w, r, http.StatusConflict, "TOTP_ALREADY_ENABLED", "TOTP is already enabled")
		return
	}

	// Validate the code against the stored encrypted secret.
	valid, err := s.totpManager.ValidateCodeWithSkew(*admin.TOTPSecret, req.Code)
	if err != nil {
		s.logger.Error("TOTP validate failed", "error", err)
		respondError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to validate TOTP code")
		return
	}
	if !valid {
		respondError(w, r, http.StatusUnauthorized, "TOTP_INVALID", "Invalid TOTP code")
		return
	}

	// Enable TOTP.
	enabled := true
	_, err = s.admins.Update(r.Context(), adminID, repository.AdminUpdate{
		TOTPEnabled: &enabled,
	})
	if err != nil {
		s.logger.Error("TOTP enable failed", "error", err)
		respondError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to enable TOTP")
		return
	}

	s.audit.Log(r.Context(), &adminID, "auth.totp.enable", "admin", &adminID, nil, nil)

	respond(w, r, http.StatusOK, map[string]string{"message": "TOTP enabled successfully"})
}

// handleTOTPDisable disables TOTP for the authenticated admin.
// Requires the current TOTP code for verification (Spec A line 53).
func (s *Server) handleTOTPDisable(w http.ResponseWriter, r *http.Request) {
	adminID := getAdminID(r.Context())

	var req totpVerifyRequest
	if err := decodeJSON(r, &req); err != nil {
		respondError(w, r, http.StatusBadRequest, "INVALID_JSON", "Invalid JSON request body")
		return
	}
	if req.Code == "" {
		respondError(w, r, http.StatusBadRequest, "MISSING_FIELDS", "Current TOTP code is required to disable MFA")
		return
	}

	admin, err := s.admins.GetByID(r.Context(), adminID)
	if err != nil || admin == nil {
		respondError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to retrieve admin")
		return
	}

	if !admin.TOTPEnabled || admin.TOTPSecret == nil {
		respondError(w, r, http.StatusBadRequest, "TOTP_NOT_ENABLED", "TOTP is not currently enabled")
		return
	}

	// Verify current TOTP code before disabling.
	if !s.acceptTOTPCode(w, r, admin, req.Code, totpActionLimitKey(adminID), "auth.totp.check") {
		return
	}

	// Clear secret and disable.
	emptySecret := ""
	enabled := false
	_, err = s.admins.Update(r.Context(), adminID, repository.AdminUpdate{
		TOTPSecret:  &emptySecret,
		TOTPEnabled: &enabled,
	})
	if err != nil {
		s.logger.Error("TOTP disable failed", "error", err)
		respondError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to disable TOTP")
		return
	}

	s.audit.Log(r.Context(), &adminID, "auth.totp.disable", "admin", &adminID, nil, nil)

	respond(w, r, http.StatusOK, map[string]string{"message": "TOTP disabled successfully"})
}

// handleMe returns the current admin's profile including role.
func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	admin, err := s.admins.GetByID(r.Context(), getAdminID(r.Context()))
	if err != nil || admin == nil {
		respondError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to get admin profile")
		return
	}
	tier, features := s.currentTierAndFeatures(r.Context())
	webmail := ""
	if s.cfg != nil && s.cfg.Webmail.Enabled {
		webmail = "https://" + s.hostname + "/webmail/"
	}
	respond(w, r, http.StatusOK, adminProfile{
		ID:           admin.ID,
		Email:        admin.Email,
		Role:         admin.Role,
		TOTPEnabled:  admin.TOTPEnabled,
		OIDCProvider: admin.OIDCProvider,
		SAMLProvider: admin.SAMLProvider,
		LastLoginAt:  admin.LastLoginAt,
		Tier:         tier,
		Features:     features,
		WebmailURL:   webmail,
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if getSessionID(r.Context()) != "" { // an API key has no session to end
		rawToken, err := s.sessions.VerifyAndExtractToken(extractSignedToken(r))
		if err == nil {
			err = s.sessions.DeleteSession(r.Context(), rawToken)
		}
		if err != nil {
			s.logger.Error("logout failed", "error", err)
		}
	}

	clearSessionCookie(w)

	respond(w, r, http.StatusOK, map[string]string{"message": "Logged out"})
}

func (s *Server) handleLogoutAll(w http.ResponseWriter, r *http.Request) {
	adminID := getAdminID(r.Context())
	if err := s.sessions.DeleteAllSessions(r.Context(), adminID); err != nil {
		s.logger.Error("logout-all failed", "error", err)
		respondError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to invalidate sessions")
		return
	}

	clearSessionCookie(w)

	respond(w, r, http.StatusOK, map[string]string{"message": "All sessions invalidated"})
}

func (s *Server) handleListSessions(w http.ResponseWriter, r *http.Request) {
	adminID := getAdminID(r.Context())
	sessions, err := s.sessions.ListSessions(r.Context(), adminID)
	if err != nil {
		s.logger.Error("list sessions failed", "error", err)
		respondError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to list sessions")
		return
	}
	respond(w, r, http.StatusOK, sessions)
}

func (s *Server) handleDeleteSession(w http.ResponseWriter, r *http.Request) {
	sessionID := chi.URLParam(r, "sessionID")
	// Scope the delete to the caller's own sessions: an admin must not be able
	// to revoke another admin's session by guessing/enumerating its ID (IDOR).
	deleted, err := s.sessions.DeleteSessionForAdmin(r.Context(), sessionID, getAdminID(r.Context()))
	if err != nil {
		s.logger.Error("delete session failed", "error", err)
		respondError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to delete session")
		return
	}
	if !deleted {
		respondError(w, r, http.StatusNotFound, "NOT_FOUND", "Session not found")
		return
	}
	respond(w, r, http.StatusOK, map[string]string{"message": "Session invalidated"})
}

// totpSessionValue names the admin and the password they signed in with, so a
// sign-in waiting for its TOTP code ends when the password changes.
func totpSessionValue(admin *repository.Admin) string {
	return admin.ID + ":" + sha256sum(admin.PasswordHash)
}

// createTOTPSession stores a temporary token in Valkey that maps to an admin.
// This is used for the two-step login flow: password verified, TOTP pending.
// TTL is 5 minutes — if the user doesn't provide a TOTP code in time, they must re-authenticate.
func (s *Server) createTOTPSession(ctx context.Context, admin *repository.Admin) (string, error) {
	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		return "", fmt.Errorf("generate TOTP session token: %w", err)
	}
	token := hex.EncodeToString(tokenBytes)

	cmd := s.vk.B().Set().Key("totp_session:" + token).Value(totpSessionValue(admin)).Ex(5 * time.Minute).Build()
	if err := s.vk.Do(ctx, cmd).Error(); err != nil {
		return "", fmt.Errorf("store TOTP session: %w", err)
	}
	return token, nil
}

// totpReplayTTL bounds how long a used TOTP code is remembered: exactly the
// window over which ValidateCodeWithSkew will still accept it
// (auth.TOTPReplayWindow = period*(2*skew+1)). Deriving it from the same source
// as the validator keeps the two from drifting if the period or skew changes.
// Remembering a code for that span blocks replay until it can no longer validate
// anyway, and the tight TTL stops the namespace from growing unbounded.
const totpReplayTTL = auth.TOTPReplayWindow

// claimTOTPCode atomically marks a TOTP code single-use for an admin and reports
// whether this was its first presentation. SET NX lets the first use through; a
// later SET NX against the still-live key returns valkey.Nil, which we surface
// as "not fresh" (a replay). Any other Valkey error is returned so the caller
// can fail closed rather than silently skip replay protection.
func (s *Server) claimTOTPCode(ctx context.Context, adminID, code string) (bool, error) {
	cmd := s.vk.B().Set().Key("totp_used:" + adminID + ":" + code).Value("1").Nx().Ex(totpReplayTTL).Build()
	if err := s.vk.Do(ctx, cmd).Error(); err != nil {
		if valkey.IsValkeyNil(err) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// getTOTPSession retrieves the totpSessionValue of a TOTP session token.
func (s *Server) getTOTPSession(ctx context.Context, token string) (string, error) {
	cmd := s.vk.B().Get().Key("totp_session:" + token).Build()
	result, err := s.vk.Do(ctx, cmd).ToString()
	if err != nil {
		return "", fmt.Errorf("TOTP session not found: %w", err)
	}
	return result, nil
}

// deleteTOTPSession removes a TOTP session token from Valkey.
func (s *Server) deleteTOTPSession(ctx context.Context, token string) {
	cmd := s.vk.B().Del().Key("totp_session:" + token).Build()
	s.vk.Do(ctx, cmd)
}
