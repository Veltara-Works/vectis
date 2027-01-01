package api

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/Veltara-Works/vectis/internal/dkim"
	"github.com/Veltara-Works/vectis/internal/repository"
)

// publicDNSResolver bypasses Docker's embedded resolver (127.0.0.11) so
// hostname→A lookups aren't intercepted by in-network containers that share
// the public hostname. Without this, mail.vectismail.com resolves to the
// postfix container's internal IP (172.x.x.x) inside the api container,
// which poisons the PTR check in deliverability reports.
var publicDNSResolver = &net.Resolver{
	PreferGo: true,
	Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		d := net.Dialer{Timeout: 3 * time.Second}
		return d.DialContext(ctx, network, "1.1.1.1:53")
	},
}

// firstPublicAddr returns the first non-RFC1918, non-loopback, non-link-local
// address in the list — defensive belt-and-braces alongside the public
// resolver, so even if Docker DNS leaks an internal address we never report
// on it.
func firstPublicAddr(addrs []string) string {
	for _, a := range addrs {
		ip := net.ParseIP(a)
		if ip == nil {
			continue
		}
		if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
			continue
		}
		return a
	}
	return ""
}

type dkimResponse struct {
	DNSName  string `json:"dns_name"`
	DNSValue string `json:"dns_value"`
	Selector string `json:"selector"`
	KeyPath  string `json:"key_path"`
}

type deliverabilityResponse struct {
	Domain string                `json:"domain"`
	Checks []deliverabilityCheck `json:"checks"`
}

type deliverabilityCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"` // "pass", "fail", "warn", "info"
	Value  string `json:"value,omitempty"`
	Hint   string `json:"hint,omitempty"`
}

// dkimDomain fetches the domain of a DKIM request. On nil, the answer has been written.
func (s *Server) dkimDomain(w http.ResponseWriter, r *http.Request) *repository.Domain {
	domain, err := s.domains.GetByID(r.Context(), chi.URLParam(r, "domainID"))
	if err != nil {
		s.logger.Error("get domain failed", "error", err)
		respondError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to get domain")
		return nil
	}
	if domain == nil {
		respondError(w, r, http.StatusNotFound, "NOT_FOUND", "Domain not found")
	}
	return domain
}

// signWithStoredKeys makes the mail filter sign with the keys in the database. On
// false, the answer has been written.
func (s *Server) signWithStoredKeys(w http.ResponseWriter, r *http.Request) bool {
	if s.cfg == nil || s.secrets == nil || s.genDir == "" {
		return true
	}
	if err := s.regenerateRspamdDKIMConfig(); err != nil {
		respondError(w, r, http.StatusInternalServerError, "DKIM_NOT_APPLIED",
			"The change is saved, but the mail filter couldn't load it, so mail is signed as before. Keep the DNS record of the old key and use Reload Config to try again.")
		return false
	}
	return true
}

// handleGenerateDKIM creates the first key of a domain that has none. Mail isn't
// signed yet then, so the key is used at once.
func (s *Server) handleGenerateDKIM(w http.ResponseWriter, r *http.Request) {
	s.dkimMu.Lock()
	defer s.dkimMu.Unlock()
	domain := s.dkimDomain(w, r)
	if domain == nil {
		return
	}
	selector := dkim.DefaultSelector()
	// A key whose file is lost can't sign anything, so it may be replaced here. Its
	// record may still be published, so the new key gets another selector.
	if domain.DKIMKeyPath != nil && *domain.DKIMKeyPath != "" {
		if _, err := dkim.ReadPublicKey(*domain.DKIMKeyPath); err == nil {
			respondError(w, r, http.StatusConflict, "DKIM_KEY_EXISTS",
				"This domain already has a DKIM key. To replace it, use POST /domains/:id/dkim/rotate")
			return
		}
		next, err := dkim.NextSelector(s.dkimBasePath, domain.Name, domain.DKIMSelector)
		if err != nil {
			s.logger.Error("generate DKIM key failed", "error", err)
			respondError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to generate DKIM key")
			return
		}
		selector = next
	}

	kp, err := dkim.GenerateKey(s.dkimBasePath, domain.Name, selector)
	if err != nil {
		s.logger.Error("generate DKIM key failed", "error", err)
		respondError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to generate DKIM key")
		return
	}
	if _, err := s.domains.Update(r.Context(), domain.ID, repository.DomainUpdate{
		DKIMSelector: &selector,
		DKIMKeyPath:  &kp.KeyPath,
	}); err != nil {
		s.logger.Error("update domain DKIM failed", "error", err)
		respondError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Key generated but failed to update domain record")
		return
	}

	adminID := getAdminID(r.Context())
	ip := clientIP(r)
	s.audit.Log(r.Context(), &adminID, "dkim.generate", "domain", &domain.ID,
		map[string]string{"selector": selector, "domain": domain.Name}, &ip)

	if !s.signWithStoredKeys(w, r) {
		return
	}
	respond(w, r, http.StatusOK, dkimResponse{
		DNSName:  kp.DNSName(),
		DNSValue: kp.DNSRecord(),
		Selector: selector,
		KeyPath:  kp.KeyPath,
	})
}

func (s *Server) handleGetDKIM(w http.ResponseWriter, r *http.Request) {
	domainID := chi.URLParam(r, "domainID")
	if !s.canAccessDomain(r.Context(), domainID) {
		respondError(w, r, http.StatusForbidden, "FORBIDDEN", "You do not have access to this domain")
		return
	}

	domain, err := s.domains.GetByID(r.Context(), domainID)
	if err != nil {
		s.logger.Error("get domain failed", "error", err)
		respondError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to get domain")
		return
	}
	if domain == nil {
		respondError(w, r, http.StatusNotFound, "NOT_FOUND", "Domain not found")
		return
	}

	rec, err := dkimRecord(domain)
	if err != nil {
		s.logger.Error("read DKIM key failed", "error", err, "path", *domain.DKIMKeyPath)
		respondError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to read DKIM key")
		return
	}
	if rec == nil {
		respondError(w, r, http.StatusNotFound, "DKIM_NOT_CONFIGURED",
			"DKIM keys have not been generated for this domain. Use POST /domains/:id/dkim/generate")
		return
	}

	respond(w, r, http.StatusOK, dkimResponse{
		DNSName:  rec.Name,
		DNSValue: rec.Value,
		Selector: domain.DKIMSelector,
		KeyPath:  *domain.DKIMKeyPath,
	})
}

// handleRotateDKIM starts replacing a domain's key: it creates the next key and
// returns the record to publish. Mail stays signed with the current key until
// handleActivateDKIM, because receivers can't check a signature whose record isn't
// there yet. While a key is waiting, the same one is returned again.
func (s *Server) handleRotateDKIM(w http.ResponseWriter, r *http.Request) {
	s.dkimMu.Lock()
	defer s.dkimMu.Unlock()
	domain := s.dkimDomain(w, r)
	if domain == nil {
		return
	}
	if domain.DKIMKeyPath == nil || *domain.DKIMKeyPath == "" {
		respondError(w, r, http.StatusNotFound, "DKIM_NOT_CONFIGURED",
			"DKIM keys have not been generated for this domain. Use POST /domains/:id/dkim/generate")
		return
	}

	if domain.DKIMNextSelector == nil {
		selector, err := dkim.NextSelector(s.dkimBasePath, domain.Name, domain.DKIMSelector)
		var kp *dkim.KeyPair
		if err == nil {
			kp, err = dkim.GenerateKey(s.dkimBasePath, domain.Name, selector)
		}
		if err != nil {
			s.logger.Error("create next DKIM key failed", "error", err)
			respondError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to generate new DKIM key")
			return
		}
		stored, err := s.domains.SetNextDKIMKey(r.Context(), domain.ID, selector, kp.KeyPath)
		if err != nil {
			s.logger.Error("store next DKIM key failed", "error", err)
			respondError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Key generated but failed to update domain record")
			return
		}
		if stored {
			adminID := getAdminID(r.Context())
			ip := clientIP(r)
			s.audit.Log(r.Context(), &adminID, "dkim.rotate", "domain", &domain.ID,
				map[string]string{"old_selector": domain.DKIMSelector, "new_selector": selector}, &ip)
		}
		// Read it back: another request may have been quicker.
		if domain = s.dkimDomain(w, r); domain == nil {
			return
		}
	}

	rec, err := nextDKIMRecord(domain)
	if err != nil {
		s.logger.Error("read next DKIM key failed", "error", err, "domain", domain.Name)
		respondError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR",
			"Failed to read the new DKIM key. Cancel the change with DELETE /domains/:id/dkim/next and start again")
		return
	}
	if rec == nil { // activated or cancelled in between
		respondNoNextDKIMKey(w, r)
		return
	}
	respond(w, r, http.StatusOK, dkimResponse{
		DNSName:  rec.Name,
		DNSValue: rec.Value,
		Selector: *domain.DKIMNextSelector,
		KeyPath:  *domain.DKIMNextKeyPath,
	})
}

func respondNoNextDKIMKey(w http.ResponseWriter, r *http.Request) {
	respondError(w, r, http.StatusConflict, "NO_NEXT_DKIM_KEY",
		"No new DKIM key is waiting for this domain. Create one with POST /domains/:id/dkim/rotate")
}

// handleActivateDKIM starts signing with the next key, once its record is published.
func (s *Server) handleActivateDKIM(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Force bool `json:"force"` // switch without looking for the record
	}
	if r.ContentLength != 0 {
		if err := decodeJSON(r, &req); err != nil {
			respondError(w, r, http.StatusBadRequest, "INVALID_JSON", "Invalid JSON request body")
			return
		}
	}
	domain := s.dkimDomain(w, r)
	if domain == nil {
		return
	}
	rec, err := nextDKIMRecord(domain)
	if err != nil { // never switch to a key that can't be read, forced or not
		s.logger.Error("read next DKIM key failed", "error", err, "domain", domain.Name)
		respondError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR",
			"Failed to read the new DKIM key. Cancel the change with DELETE /domains/:id/dkim/next and start again")
		return
	}
	if rec == nil {
		respondNoNextDKIMKey(w, r)
		return
	}
	if !req.Force {
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		if problem, _ := dkimRecordProblem(ctx, publicDNSResolver, rec); problem != "" {
			respondError(w, r, http.StatusConflict, "DKIM_RECORD_NOT_FOUND", problem+" Mail is still signed with the current key.")
			return
		}
	}

	selector := *domain.DKIMNextSelector
	switched, err := s.domains.ActivateNextDKIMKey(r.Context(), domain.ID, selector)
	if err != nil {
		s.logger.Error("activate next DKIM key failed", "error", err)
		respondError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to switch to the new DKIM key")
		return
	}
	if !switched {
		respondNoNextDKIMKey(w, r)
		return
	}
	adminID := getAdminID(r.Context())
	ip := clientIP(r)
	s.audit.Log(r.Context(), &adminID, "dkim.activate", "domain", &domain.ID,
		map[string]any{"old_selector": domain.DKIMSelector, "new_selector": selector, "forced": req.Force}, &ip)

	if !s.signWithStoredKeys(w, r) {
		return
	}
	respond(w, r, http.StatusOK, map[string]string{
		"selector":     selector,
		"old_selector": domain.DKIMSelector,
		"old_dns_name": fmt.Sprintf("%s._domainkey.%s", domain.DKIMSelector, domain.Name),
	})
}

// handleCancelDKIM gives up replacing the key. The key file stays: its record may
// be published already, and a selector is never used for two keys.
func (s *Server) handleCancelDKIM(w http.ResponseWriter, r *http.Request) {
	domain := s.dkimDomain(w, r)
	if domain == nil {
		return
	}
	if domain.DKIMNextSelector == nil {
		respondNoNextDKIMKey(w, r)
		return
	}
	selector := *domain.DKIMNextSelector
	dropped, err := s.domains.DropNextDKIMKey(r.Context(), domain.ID, selector)
	if err != nil {
		s.logger.Error("cancel next DKIM key failed", "error", err)
		respondError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to cancel the new DKIM key")
		return
	}
	if !dropped {
		respondNoNextDKIMKey(w, r)
		return
	}
	adminID := getAdminID(r.Context())
	ip := clientIP(r)
	s.audit.Log(r.Context(), &adminID, "dkim.cancel", "domain", &domain.ID, map[string]string{"new_selector": selector}, &ip)
	respond(w, r, http.StatusOK, map[string]string{"message": "The new DKIM key is cancelled"})
}

type txtDNS interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

// dkimRecordProblem says why receivers couldn't check signatures with the key of rec,
// or returns "" if its record is published. certain is false if the DNS gave no answer.
func dkimRecordProblem(ctx context.Context, dns txtDNS, rec *dnsRecord) (problem string, certain bool) {
	// The dot at the end keeps the resolver from trying local search domains.
	found, err := dns.LookupTXT(ctx, rec.Name+".")
	var dnsErr *net.DNSError
	switch {
	case publishesDKIMKey(found, rec.Value):
		return "", true
	case len(found) > 0:
		return fmt.Sprintf("The TXT record %s is in the DNS, but with another value.", rec.Name), true
	case err != nil && !(errors.As(err, &dnsErr) && dnsErr.IsNotFound):
		return fmt.Sprintf("The TXT record %s couldn't be looked up. Try again in a few minutes.", rec.Name), false
	}
	return fmt.Sprintf("The TXT record %s isn't in the DNS yet. New records can take some hours to appear.", rec.Name), true
}

// dkimSelectorProblem says why the domain's current key can't be used under another
// selector, or returns "". Mail is signed with the new name at once, so a record
// that works now must not be swapped for one that doesn't.
func (s *Server) dkimSelectorProblem(ctx context.Context, dns txtDNS, domain *repository.Domain, selector string) (code, problem string) {
	if selector == domain.DKIMSelector {
		return "", ""
	}
	if domain.DKIMNextSelector != nil {
		return "DKIM_KEY_WAITING", "A new DKIM key is waiting for this domain. Switch to it or cancel it first."
	}
	current, err := dkimRecord(domain)
	if err != nil || current == nil {
		return "", "" // nothing is signed now
	}
	own := filepath.Join(s.dkimBasePath, domain.Name, selector+".key")
	if _, err := os.Lstat(own); err == nil && own != *domain.DKIMKeyPath {
		return "DKIM_SELECTOR_IN_USE", fmt.Sprintf("The selector %s belongs to another DKIM key of this domain. Choose a new one.", selector)
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	const unchanged = " The selector stays as it is."
	if problem, certain := dkimRecordProblem(ctx, dns, current); !certain {
		return "DKIM_RECORD_NOT_FOUND", problem + unchanged
	} else if problem != "" {
		return "", "" // a new domain: receivers can't check its signatures now either
	}
	renamed := *current
	renamed.Name = fmt.Sprintf("%s._domainkey.%s", selector, domain.Name)
	if problem, _ := dkimRecordProblem(ctx, dns, &renamed); problem != "" {
		return "DKIM_RECORD_NOT_FOUND", problem + unchanged
	}
	return "", ""
}

// publishesDKIMKey reports whether one of a name's TXT records has the key of want.
// Only the key counts: owners may write the other tags differently.
func publishesDKIMKey(found []string, want string) bool {
	key := func(record string) string {
		for _, tag := range strings.Split(record, ";") {
			name, value, _ := strings.Cut(tag, "=")
			if strings.TrimSpace(name) == "p" {
				return strings.Join(strings.Fields(value), "")
			}
		}
		return ""
	}
	wanted := key(want)
	return wanted != "" && slices.ContainsFunc(found, func(f string) bool { return key(f) == wanted })
}

func (s *Server) handleDeliverability(w http.ResponseWriter, r *http.Request) {
	domainID := chi.URLParam(r, "domainID")
	if !s.canAccessDomain(r.Context(), domainID) {
		respondError(w, r, http.StatusForbidden, "FORBIDDEN", "You do not have access to this domain")
		return
	}

	domain, err := s.domains.GetByID(r.Context(), domainID)
	if err != nil {
		s.logger.Error("get domain failed", "error", err)
		respondError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to get domain")
		return
	}
	if domain == nil {
		respondError(w, r, http.StatusNotFound, "NOT_FOUND", "Domain not found")
		return
	}

	var checks []deliverabilityCheck

	// MX record check. Docker's embedded DNS resolver (127.0.0.11) has
	// known flakiness forwarding MX queries — go straight to a public
	// resolver so deliverability results match what remote senders see.
	dnsCtx, dnsCancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer dnsCancel()
	mxRecords, err := publicDNSResolver.LookupMX(dnsCtx, domain.Name)
	if err != nil || len(mxRecords) == 0 {
		checks = append(checks, deliverabilityCheck{
			Name:   "MX",
			Status: "fail",
			Hint:   fmt.Sprintf("No MX record found for %s. Add: %s MX 10 %s", domain.Name, domain.Name, s.hostname),
		})
	} else {
		hosts := make([]string, 0, len(mxRecords))
		for _, mx := range mxRecords {
			hosts = append(hosts, strings.TrimSuffix(mx.Host, "."))
		}
		checks = append(checks, deliverabilityCheck{
			Name:   "MX",
			Status: "pass",
			Value:  strings.Join(hosts, ", "),
		})
	}

	// SPF record check — public resolver for consistency with MX above.
	txtRecords, _ := publicDNSResolver.LookupTXT(dnsCtx, domain.Name)
	spfFound := false
	for _, txt := range txtRecords {
		if strings.HasPrefix(txt, "v=spf1") {
			spfFound = true
			checks = append(checks, deliverabilityCheck{
				Name:   "SPF",
				Status: "pass",
				Value:  txt,
			})
			break
		}
	}
	if !spfFound {
		checks = append(checks, deliverabilityCheck{
			Name:   "SPF",
			Status: "fail",
			Hint:   fmt.Sprintf("No SPF record found. Add TXT at %s: %s", domain.Name, dkim.SPFRecord("")),
		})
	}

	// DKIM record check
	if domain.DKIMKeyPath != nil && *domain.DKIMKeyPath != "" {
		dkimHost := fmt.Sprintf("%s._domainkey.%s", domain.DKIMSelector, domain.Name)
		if rec, err := dkimRecord(domain); err != nil {
			s.logger.Error("read DKIM key failed", "error", err, "path", *domain.DKIMKeyPath)
			checks = append(checks, deliverabilityCheck{Name: "DKIM", Status: "fail",
				Hint: "The DKIM key on this server can't be read, so mail isn't signed. Create a new one on the Domains page."})
		} else if problem, _ := dkimRecordProblem(dnsCtx, publicDNSResolver, rec); problem != "" {
			checks = append(checks, deliverabilityCheck{Name: "DKIM", Status: "fail",
				Hint: fmt.Sprintf("%s It should be: %s", problem, rec.Value)})
		} else {
			checks = append(checks, deliverabilityCheck{Name: "DKIM", Status: "pass",
				Value: fmt.Sprintf("%s (selector: %s)", dkimHost, domain.DKIMSelector)})
		}
	} else {
		checks = append(checks, deliverabilityCheck{
			Name:   "DKIM",
			Status: "warn",
			Hint:   "DKIM keys not generated. Use POST /domains/:id/dkim/generate",
		})
	}

	// DMARC record check
	dmarcTxt, _ := publicDNSResolver.LookupTXT(dnsCtx, "_dmarc."+domain.Name)
	dmarcFound := false
	for _, txt := range dmarcTxt {
		if strings.HasPrefix(txt, "v=DMARC1") {
			dmarcFound = true
			checks = append(checks, deliverabilityCheck{
				Name:   "DMARC",
				Status: "pass",
				Value:  txt,
			})
			break
		}
	}
	if !dmarcFound {
		checks = append(checks, deliverabilityCheck{
			Name:   "DMARC",
			Status: "fail",
			Hint:   fmt.Sprintf("No DMARC record found. Add TXT at _dmarc.%[1]s: %[2]s (other providers send their reports to dmarc@%[1]s: create that address if you want to read them)", domain.Name, dkim.DMARCRecord(domain.Name)),
		})
	}

	// TXT verification auto-check: if domain is not yet verified, check if the
	// verification token is present in TXT records and auto-verify.
	if domain.VerificationStatus != "verified" && domain.VerificationToken != nil && *domain.VerificationToken != "" {
		verifyFound := false
		for _, txt := range txtRecords {
			if strings.TrimSpace(txt) == *domain.VerificationToken {
				verifyFound = true
				break
			}
		}
		if verifyFound {
			verified := "verified"
			s.domains.Update(r.Context(), domainID, repository.DomainUpdate{VerificationStatus: &verified})
			checks = append(checks, deliverabilityCheck{
				Name:   "Verification",
				Status: "pass",
				Value:  "Domain ownership verified via TXT record",
			})
		} else {
			checks = append(checks, deliverabilityCheck{
				Name:   "Verification",
				Status: "warn",
				Hint:   fmt.Sprintf("Domain not verified. Add TXT record: %s", *domain.VerificationToken),
			})
		}
	} else if domain.VerificationStatus == "verified" {
		checks = append(checks, deliverabilityCheck{
			Name:   "Verification",
			Status: "pass",
			Value:  "Domain ownership verified",
		})
	}

	// PTR record check (reverse DNS).
	// Resolve the hostname via a public resolver rather than Docker's
	// embedded DNS — otherwise `mail.vectismail.com` collides with the
	// postfix container's hostname inside the same network and we report
	// on a 172.x internal IP instead of the real public one.
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	addrs, _ := publicDNSResolver.LookupHost(ctx, s.hostname)
	publicAddr := firstPublicAddr(addrs)
	if publicAddr != "" {
		names, _ := publicDNSResolver.LookupAddr(ctx, publicAddr)
		if len(names) > 0 {
			checks = append(checks, deliverabilityCheck{
				Name:   "PTR",
				Status: "pass",
				Value:  fmt.Sprintf("%s → %s", publicAddr, strings.TrimSuffix(names[0], ".")),
			})
		} else {
			checks = append(checks, deliverabilityCheck{
				Name:   "PTR",
				Status: "warn",
				Hint:   fmt.Sprintf("No PTR record for %s. Ask your hosting provider to set it to %s", publicAddr, s.hostname),
			})
		}
	}

	respond(w, r, http.StatusOK, deliverabilityResponse{
		Domain: domain.Name,
		Checks: checks,
	})
}
