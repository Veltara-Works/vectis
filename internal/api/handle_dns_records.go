package api

import (
	"encoding/base64"
	"fmt"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/Veltara-Works/vectis/internal/dkim"
	"github.com/Veltara-Works/vectis/internal/repository"
)

// dnsRecord is a DNS record the owner of a domain has to publish. The Setup Wizard
// and the Deliverability page both show what comes from here.
type dnsRecord struct {
	ID       string `json:"id"` // mx, spf, dkim, dkim_next, dmarc, verification, server_spf
	Type     string `json:"type"`
	Name     string `json:"name"`
	Value    string `json:"value"`
	Priority int    `json:"priority,omitempty"`
	Required bool   `json:"required"`

	// Host is Name without Zone, the domain as the DNS provider manages it, or "@"
	// for Zone itself. Both are left out when the zone isn't certain.
	Host string `json:"host,omitempty"`
	Zone string `json:"zone,omitempty"`
}

func (s *Server) handleGetDNSRecords(w http.ResponseWriter, r *http.Request) {
	domain, err := s.domains.GetByID(r.Context(), chi.URLParam(r, "domainID"))
	if err != nil {
		s.logger.Error("get domain failed", "error", err)
		respondError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to get domain")
		return
	}
	if domain == nil {
		respondError(w, r, http.StatusNotFound, "NOT_FOUND", "Domain not found")
		return
	}
	records := s.dnsRecords(domain)
	setHosts(r.Context(), publicDNSResolver, records, domain.Name, s.hostname)
	respond(w, r, http.StatusOK, map[string]any{
		"domain": domain.Name, "server": s.hostname, "records": records,
	})
}

func (s *Server) dnsRecords(domain *repository.Domain) []dnsRecord {
	records := []dnsRecord{
		{ID: "mx", Type: "MX", Name: domain.Name, Value: s.hostname, Priority: 10, Required: true},
		{ID: "spf", Type: "TXT", Name: domain.Name, Value: dkim.SPFRecord(""), Required: true},
	}
	if rec, err := dkimRecord(domain); err != nil {
		s.logger.Error("read DKIM key failed", "error", err, "domain", domain.Name)
	} else if rec != nil {
		records = append(records, *rec)
	}
	if rec, err := nextDKIMRecord(domain); err != nil {
		s.logger.Error("read next DKIM key failed", "error", err, "domain", domain.Name)
	} else if rec != nil {
		records = append(records, *rec)
	}
	records = append(records, dnsRecord{ID: "dmarc", Type: "TXT", Name: "_dmarc." + domain.Name, Value: dkim.DMARCRecord(domain.Name)})
	if domain.VerificationStatus != "verified" && domain.VerificationToken != nil && *domain.VerificationToken != "" {
		records = append(records, dnsRecord{ID: "verification", Type: "TXT", Name: domain.Name, Value: *domain.VerificationToken, Required: true})
	}
	if s.hostname != domain.Name { // otherwise the domain's own SPF record covers it
		records = append(records, dnsRecord{ID: "server_spf", Type: "TXT", Name: s.hostname, Value: dkim.HostnameSPFRecord})
	}
	return records
}

// dkimRecord returns the domain's DKIM record, or nil if it has no key yet.
func dkimRecord(domain *repository.Domain) (*dnsRecord, error) {
	if domain.DKIMKeyPath == nil || *domain.DKIMKeyPath == "" {
		return nil, nil
	}
	rec, err := keyRecord(domain.Name, domain.DKIMSelector, *domain.DKIMKeyPath)
	if err != nil {
		return nil, err
	}
	rec.ID, rec.Required = "dkim", true
	return rec, nil
}

// nextDKIMRecord returns the record of the key that waits to replace the current
// one, or nil if none does.
func nextDKIMRecord(domain *repository.Domain) (*dnsRecord, error) {
	if domain.DKIMNextSelector == nil || domain.DKIMNextKeyPath == nil {
		return nil, nil
	}
	rec, err := keyRecord(domain.Name, *domain.DKIMNextSelector, *domain.DKIMNextKeyPath)
	if err != nil {
		return nil, err
	}
	rec.ID = "dkim_next"
	return rec, nil
}

func keyRecord(domain, selector, keyPath string) (*dnsRecord, error) {
	pubDER, err := dkim.ReadPublicKey(keyPath)
	if err != nil {
		return nil, err
	}
	return &dnsRecord{
		Type:  "TXT",
		Name:  fmt.Sprintf("%s._domainkey.%s", selector, domain),
		Value: "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(pubDER),
	}, nil
}
