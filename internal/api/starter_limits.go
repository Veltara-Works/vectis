package api

import (
	"context"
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

// starterLimits is what the "above the Starter limits" notice needs to know.
type starterLimits struct {
	OverLimit      bool `json:"over_limit"` // on Starter and above its limits
	Domains        int  `json:"domains"`
	CrowdedDomains int  `json:"domains_over_mailbox_limit"`
	MaxDomains     int  `json:"starter_max_domains"`
	MaxMailboxes   int  `json:"starter_max_mailboxes_per_domain"`
}

// handleStarterLimits tells the admin UI whether to show that notice. A server
// gets above the limits when Pro ends: existing domains and mailboxes keep
// working, but none can be added.
func (s *Server) handleStarterLimits(w http.ResponseWriter, r *http.Request) {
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
	respond(w, r, http.StatusOK, starterLimits{
		OverLimit:      overStarterLimits(domains, crowded) && s.isOnStarter(r.Context()),
		Domains:        domains,
		CrowdedDomains: crowded,
		MaxDomains:     starterMaxDomains,
		MaxMailboxes:   starterMaxMailboxesPerDomain,
	})
}

// isOnStarter reports whether the server is on Starter for certain. If the tier
// can't be determined the answer is no: a paying customer must not be told to
// upgrade because the license service can't be reached.
func (s *Server) isOnStarter(ctx context.Context) bool {
	tier, err := s.featureGate.ResolveTier(ctx)
	if err == nil && tier == validonx.TierFree {
		// ResolveTier accepts the saved license answer whatever its age. A
		// feature check refreshes one older than 5 minutes, so that the notice
		// goes away for a customer who has just paid again.
		s.featureGate.HasFeature(ctx, validonx.FeatureAnalytics)
		tier, err = s.featureGate.ResolveTier(ctx)
	}
	return err == nil && tier == validonx.TierFree
}
