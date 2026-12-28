package api

import (
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/Veltara-Works/vectis/internal/auth"
	"github.com/Veltara-Works/vectis/internal/repository"
)

type createAPIKeyRequest struct {
	Name            string   `json:"name"`
	ScopedDomainIDs []string `json:"scoped_domain_ids,omitempty"`
	RateLimit       *int     `json:"rate_limit,omitempty"`      // requests per minute; default 60
	ExpiresInDays   *int     `json:"expires_in_days,omitempty"` // 0 or omit = never
	TOTPCode        string   `json:"totp_code,omitempty"`       // see requireTOTPIfEnabled
}

type createAPIKeyResponse struct {
	Key    string            `json:"key"` // raw key — shown only once
	APIKey repository.APIKey `json:"api_key"`
}

// scopeWithin reports whether an API key scoped to child stays inside parent. An
// empty child means all domains, so it is never within a scoped parent.
func scopeWithin(child, parent []string) bool {
	return len(child) > 0 && len(intersectDomainIDs(child, parent)) == len(child)
}

// --- GET /api/v1/api-keys ---

func (s *Server) handleListAPIKeys(w http.ResponseWriter, r *http.Request) {
	role := getAdminRole(r.Context())
	adminID := getAdminID(r.Context())

	var keys []repository.APIKey
	var err error

	scope, _ := getAPIKeyScope(r.Context())
	scoped := isScopedAPIKey(r.Context())
	if auth.CanManageAdmins(role) && !scoped {
		keys, err = s.apiKeys.ListAll(r.Context())
	} else {
		keys, err = s.apiKeys.ListByAdmin(r.Context(), adminID)
	}

	if err != nil {
		s.logger.Error("list api keys failed", "error", err)
		respondError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to list API keys")
		return
	}

	if scoped {
		visible := []repository.APIKey{}
		for _, k := range keys {
			if scopeWithin(k.ScopedDomainIDs, scope) {
				visible = append(visible, k)
			}
		}
		keys = visible
	}
	if keys == nil {
		keys = []repository.APIKey{}
	}
	respond(w, r, http.StatusOK, keys)
}

// --- POST /api/v1/api-keys ---

func (s *Server) handleCreateAPIKey(w http.ResponseWriter, r *http.Request) {
	var req createAPIKeyRequest
	if err := decodeJSON(r, &req); err != nil {
		respondError(w, r, http.StatusBadRequest, "INVALID_JSON", "Invalid JSON request body")
		return
	}

	if req.Name == "" {
		respondError(w, r, http.StatusBadRequest, "MISSING_FIELDS", "API key name is required")
		return
	}

	// R4 (findings C1 + K2): the new key's scope must sit within the caller's own
	// effective domain scope. getAllowedDomainIDs is nil only for genuinely
	// unrestricted principals (session/unscoped-key super_admin or admin), who
	// may create any scope; otherwise it is the caller's allow-list — a scoped
	// API key's ScopedDomainIDs (via R3) or a domain_admin's junction. A
	// restricted caller may only mint a key scoped to a subset of that list, and
	// never an unscoped ("all domains") key.
	if allowed := s.getAllowedDomainIDs(r.Context()); allowed != nil {
		if len(req.ScopedDomainIDs) == 0 {
			respondError(w, r, http.StatusForbidden, "SCOPE_ESCALATION",
				"You cannot create an unscoped API key")
			return
		}
		allowedSet := make(map[string]bool, len(allowed))
		for _, d := range allowed {
			allowedSet[d] = true
		}
		for _, d := range req.ScopedDomainIDs {
			if !allowedSet[d] {
				respondError(w, r, http.StatusForbidden, "SCOPE_ESCALATION",
					"New API key scope must be within your own domain scope")
				return
			}
		}
	}

	if !s.requireTOTPIfEnabled(w, r, req.TOTPCode) {
		return
	}

	rawKey, keyHash, keyPrefix, err := auth.GenerateAPIKey()
	if err != nil {
		s.logger.Error("generate api key failed", "error", err)
		respondError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to generate API key")
		return
	}

	rateLimit := 60
	if req.RateLimit != nil && *req.RateLimit >= 0 {
		rateLimit = *req.RateLimit
	}

	var expiresAt *time.Time
	if req.ExpiresInDays != nil && *req.ExpiresInDays > 0 {
		t := time.Now().UTC().AddDate(0, 0, *req.ExpiresInDays)
		expiresAt = &t
	}

	apiKey, err := s.apiKeys.Create(r.Context(), repository.APIKeyCreate{
		AdminID:         getAdminID(r.Context()),
		Name:            req.Name,
		KeyHash:         keyHash,
		KeyPrefix:       keyPrefix,
		ScopedDomainIDs: req.ScopedDomainIDs,
		RateLimit:       rateLimit,
		ExpiresAt:       expiresAt,
	})
	if err != nil {
		s.logger.Error("create api key failed", "error", err)
		respondError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to create API key")
		return
	}

	adminID := getAdminID(r.Context())
	ip := clientIP(r)
	s.audit.Log(r.Context(), &adminID, "apikey.create", "api_key", &apiKey.ID,
		map[string]string{"name": apiKey.Name, "prefix": apiKey.KeyPrefix}, &ip)

	respond(w, r, http.StatusCreated, createAPIKeyResponse{
		Key:    rawKey,
		APIKey: *apiKey,
	})
}

// --- DELETE /api/v1/api-keys/{keyID} ---

func (s *Server) handleRevokeAPIKey(w http.ResponseWriter, r *http.Request) {
	keyID := chi.URLParam(r, "keyID")
	adminID := getAdminID(r.Context())
	role := getAdminRole(r.Context())

	// Verify ownership or super_admin.
	key, err := s.apiKeys.GetByID(r.Context(), keyID)
	if err != nil {
		s.logger.Error("get api key failed", "error", err)
		respondError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to get API key")
		return
	}
	if key == nil {
		respondError(w, r, http.StatusNotFound, "NOT_FOUND", "API key not found")
		return
	}
	if scope, _ := getAPIKeyScope(r.Context()); isScopedAPIKey(r.Context()) &&
		(key.AdminID != adminID || !scopeWithin(key.ScopedDomainIDs, scope)) {
		respondError(w, r, http.StatusForbidden, "API_KEY_DOMAIN_SCOPE",
			"This API key can only revoke its owner's keys within its own domains")
		return
	}
	if key.AdminID != adminID && !auth.CanManageAdmins(role) {
		respondError(w, r, http.StatusForbidden, "FORBIDDEN", "You can only revoke your own API keys")
		return
	}

	revoked, err := s.apiKeys.Revoke(r.Context(), keyID)
	if err != nil {
		s.logger.Error("revoke api key failed", "error", err)
		respondError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to revoke API key")
		return
	}
	if !revoked {
		respondError(w, r, http.StatusNotFound, "NOT_FOUND", "API key not found")
		return
	}

	ip := clientIP(r)
	s.audit.Log(r.Context(), &adminID, "apikey.revoke", "api_key", &keyID, nil, &ip)

	respond(w, r, http.StatusOK, map[string]string{"message": "API key revoked"})
}
