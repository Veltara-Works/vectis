package api

import (
	"net/http"

	"github.com/Veltara-Works/vectis/internal/validonx"
)

// Limits of the Starter plan, as published on the pricing page. Pro and
// Enterprise have none.
const (
	starterMaxDomains            = 3
	starterMaxMailboxesPerDomain = 25
)

// overStarterLimits reports whether a server is above the Starter limits, given
// its domains and how many of them have more mailboxes than Starter includes.
func overStarterLimits(domains, crowdedDomains int) bool {
	return domains > starterMaxDomains || crowdedDomains > 0
}

// handleStarterLimits tells the admin UI whether to show the "above the Starter
// limits" notice. That happens when Pro ends: existing domains and mailboxes
// keep working, but none can be added.
func (s *Server) handleStarterLimits(w http.ResponseWriter, r *http.Request) {
	// On an error the tier is unknown, not Starter: a paying customer must not
	// be told to upgrade because the license service can't be reached.
	if tier, err := s.featureGate.ResolveTier(r.Context()); err != nil || tier != validonx.TierFree {
		respond(w, r, http.StatusOK, map[string]any{"over_limit": false})
		return
	}

	domains, err := s.domains.Count(r.Context(), nil)
	if err != nil {
		s.logger.Error("count domains failed", "error", err)
		respondError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to check the plan limits")
		return
	}
	crowded, err := s.domains.CountWithMoreMailboxesThan(r.Context(), starterMaxMailboxesPerDomain)
	if err != nil {
		s.logger.Error("count domains over the mailbox limit failed", "error", err)
		respondError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to check the plan limits")
		return
	}
	respond(w, r, http.StatusOK, map[string]any{
		"over_limit":                 overStarterLimits(domains, crowded),
		"domains":                    domains,
		"max_domains":                starterMaxDomains,
		"domains_over_mailbox_limit": crowded,
		"max_mailboxes_per_domain":   starterMaxMailboxesPerDomain,
	})
}
