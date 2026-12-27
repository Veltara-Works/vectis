package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/Veltara-Works/vectis/internal/mail"
	"github.com/Veltara-Works/vectis/internal/repository"
)

// validateWebhookURL hardens the admin-settable webhook endpoint against SSRF
// (MAIL-2). Webhook events are POSTed server-side, so a super_admin (or a CSRF
// against one) must not be able to aim the dispatcher at cloud-metadata,
// loopback, or internal-network hosts. Unlike the ValidonX base_url there is no
// loopback dev-hatch — a webhook to localhost has no legitimate use. This is
// the set-time check; the dispatcher additionally blocks at connect time
// (webhook.go), which is what actually defends against DNS rebinding.
func validateWebhookURL(ctx context.Context, raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Scheme != "https" {
		return fmt.Errorf("Webhook URL must be a valid absolute https:// URL")
	}
	host := u.Hostname()
	if strings.EqualFold(host, "localhost") {
		return fmt.Errorf("Webhook URL must not target localhost")
	}
	// Use the same predicate the dispatcher enforces at dial time
	// (mail.IsBlockedWebhookIP) so a URL accepted here can't then be permanently
	// rejected at dispatch — it covers loopback, private, link-local/metadata,
	// CGNAT, multicast, and unspecified.
	if ip := net.ParseIP(host); ip != nil {
		if mail.IsBlockedWebhookIP(ip) {
			return fmt.Errorf("Webhook URL must not point at a private, loopback, or link-local address")
		}
		return nil
	}
	// Reject hostnames that resolve to a blocked address. Best-effort + bounded
	// (5s): a name that doesn't resolve can't be an SSRF target — the POST just
	// fails to connect — so a lookup error is not itself a rejection.
	lookupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if ips, lookupErr := net.DefaultResolver.LookupIP(lookupCtx, "ip", host); lookupErr == nil {
		for _, ip := range ips {
			if mail.IsBlockedWebhookIP(ip) {
				return fmt.Errorf("Webhook URL host %q resolves to a private, loopback, or link-local address", host)
			}
		}
	}
	return nil
}

var validWebhookEvents = map[string]bool{
	"mail.sent":          true,
	"mail.delivered":     true,
	"mail.bounced":       true,
	"mail.failed":        true,
	"mail.complained":    true,
	"mail.received":      true,
	"mail.received.full": true,
	"mail.spam":          true,
	"*":                  true,
}

type createWebhookRequest struct {
	DomainID *string  `json:"domain_id,omitempty"` // null = global
	URL      string   `json:"url"`
	Events   []string `json:"events"` // e.g. ["mail.sent", "mail.bounced"]
}

type webhookView struct {
	ID        string   `json:"id"`
	DomainID  *string  `json:"domain_id,omitempty"`
	URL       string   `json:"url"`
	Events    []string `json:"events"`
	Active    bool     `json:"active"`
	CreatedBy string   `json:"created_by"`
	CreatedAt string   `json:"created_at"`
}

func toWebhookView(w repository.Webhook) webhookView {
	return webhookView{
		ID:        w.ID,
		DomainID:  w.DomainID,
		URL:       w.URL,
		Events:    w.Events,
		Active:    w.Active,
		CreatedBy: w.CreatedBy,
		CreatedAt: w.CreatedAt.Format("2006-01-02T15:04:05Z"),
	}
}

// --- GET /api/v1/webhooks ---

func (s *Server) handleListWebhooks(w http.ResponseWriter, r *http.Request) {
	webhooks, err := s.webhooks.ListAll(r.Context())
	if err != nil {
		s.logger.Error("list webhooks failed", "error", err)
		respondError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to list webhooks")
		return
	}

	// R2: drop webhooks outside the caller's domain scope. ListAll returns every
	// tenant's rows (endpoint URLs + domain_id); a scoped key must only see its
	// own domains' webhooks. Global webhooks (nil DomainID) are visible only to
	// unrestricted callers (session / unscoped key / all-domains admin).
	allowedSet, unrestricted := s.domainFilter(r.Context())
	views := make([]webhookView, 0, len(webhooks))
	for _, wh := range webhooks {
		if !unrestricted {
			if wh.DomainID == nil || !allowedSet[*wh.DomainID] {
				continue
			}
		}
		views = append(views, toWebhookView(wh))
	}
	respond(w, r, http.StatusOK, views)
}

// --- POST /api/v1/webhooks ---

func (s *Server) handleCreateWebhook(w http.ResponseWriter, r *http.Request) {
	var req createWebhookRequest
	if err := decodeJSON(r, &req); err != nil {
		respondError(w, r, http.StatusBadRequest, "INVALID_JSON", "Invalid JSON request body")
		return
	}

	if req.URL == "" {
		respondError(w, r, http.StatusBadRequest, "MISSING_FIELDS", "url is required")
		return
	}
	if err := validateWebhookURL(r.Context(), req.URL); err != nil {
		respondError(w, r, http.StatusBadRequest, "INVALID_URL", err.Error())
		return
	}
	if len(req.Events) == 0 {
		respondError(w, r, http.StatusBadRequest, "MISSING_FIELDS", "at least one event type is required")
		return
	}
	for _, e := range req.Events {
		if !validWebhookEvents[e] {
			respondError(w, r, http.StatusBadRequest, "INVALID_EVENT",
				"Unknown event type: "+e)
			return
		}
	}

	// A webhook without a domain covers all domains, so it takes a caller with
	// access to all of them.
	if req.DomainID != nil && *req.DomainID == "" {
		req.DomainID = nil
	}
	if req.DomainID != nil {
		if !s.canAccessDomain(r.Context(), *req.DomainID) {
			respondError(w, r, http.StatusForbidden, "FORBIDDEN", "You do not have access to this domain")
			return
		}
	} else if _, unrestricted := s.domainFilter(r.Context()); !unrestricted {
		respondError(w, r, http.StatusForbidden, "API_KEY_DOMAIN_SCOPE",
			"This API key is limited to specific domains. Set domain_id to one of them.")
		return
	}

	// Generate signing secret. A crypto/rand failure must abort, not silently
	// persist an all-zero secret that would let anyone forge webhook signatures
	// (audit #149).
	secretBytes := make([]byte, 32)
	if _, err := rand.Read(secretBytes); err != nil {
		s.logger.Error("generate webhook signing secret failed", "error", err)
		respondError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to generate signing secret")
		return
	}
	secret := hex.EncodeToString(secretBytes)

	wh, err := s.webhooks.Create(r.Context(), repository.WebhookCreate{
		DomainID:  req.DomainID,
		URL:       req.URL,
		Secret:    secret,
		Events:    req.Events,
		CreatedBy: getAdminID(r.Context()),
	})
	if err != nil {
		s.logger.Error("create webhook failed", "error", err)
		respondError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to create webhook")
		return
	}

	adminID := getAdminID(r.Context())
	ip := clientIP(r)
	s.audit.Log(r.Context(), &adminID, "webhook.create", "webhook", &wh.ID,
		map[string]string{"url": wh.URL}, &ip)

	// Mirror the API-key creation pattern: raw secret at the top level with
	// a "shown once" contract, persistent view nested. Subsequent GETs never
	// include the secret (toWebhookView has no Secret field).
	type createResponse struct {
		Secret  string      `json:"secret"` // raw signing secret — shown only once
		Webhook webhookView `json:"webhook"`
	}
	respond(w, r, http.StatusCreated, createResponse{
		Secret:  secret,
		Webhook: toWebhookView(*wh),
	})
}

// --- DELETE /api/v1/webhooks/{webhookID} ---

func (s *Server) handleDeleteWebhook(w http.ResponseWriter, r *http.Request) {
	webhookID := chi.URLParam(r, "webhookID")

	// R2: resolve the row's domain and enforce scope before deleting — this was
	// a by-id delete with no ownership check (finding A6: delete any tenant's
	// webhook). A domain-scoped webhook must pass canAccessDomain; a global
	// webhook (nil DomainID) may only be deleted by an unrestricted caller.
	wh, err := s.webhooks.GetByID(r.Context(), webhookID)
	if err != nil {
		s.logger.Error("get webhook failed", "error", err)
		respondError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to get webhook")
		return
	}
	if wh == nil {
		respondError(w, r, http.StatusNotFound, "NOT_FOUND", "Webhook not found")
		return
	}
	if wh.DomainID != nil {
		if !s.canAccessDomain(r.Context(), *wh.DomainID) {
			respondError(w, r, http.StatusForbidden, "FORBIDDEN", "You do not have access to this webhook")
			return
		}
	} else if _, unrestricted := s.domainFilter(r.Context()); !unrestricted {
		respondError(w, r, http.StatusForbidden, "FORBIDDEN", "You do not have access to this webhook")
		return
	}

	deleted, err := s.webhooks.Delete(r.Context(), webhookID, s.getAllowedDomainIDs(r.Context()))
	if err != nil {
		s.logger.Error("delete webhook failed", "error", err)
		respondError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to delete webhook")
		return
	}
	if !deleted {
		respondError(w, r, http.StatusNotFound, "NOT_FOUND", "Webhook not found")
		return
	}

	adminID := getAdminID(r.Context())
	ip := clientIP(r)
	s.audit.Log(r.Context(), &adminID, "webhook.delete", "webhook", &webhookID, nil, &ip)

	respond(w, r, http.StatusOK, map[string]string{"message": "Webhook deleted"})
}
