package api

import (
	"context"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/Veltara-Works/vectis/internal/dkim"
)

// Product notification emails (password reset, backup, certificate, update)
// are sent from noreply@<hostname>. Nothing else on the server covers that
// address: a hosted domain has its own SPF and DKIM records, the hostname often
// has neither, and then receivers that enforce DMARC drop the mail silently
// (#377).

// systemMailDNS is the subset of net.Resolver the check needs.
type systemMailDNS interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
	LookupHost(ctx context.Context, host string) ([]string, error)
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
}

type systemMailResponse struct {
	From   string `json:"from"`
	Status string `json:"status"` // "pass", "warn", "fail"
	Detail string `json:"detail"`
	// The record to publish when status isn't "pass".
	RecordName  string `json:"record_name,omitempty"`
	RecordValue string `json:"record_value,omitempty"`
}

// handleSystemMailCheck reports whether notification emails would pass DMARC
// at an external receiver.
func (s *Server) handleSystemMailCheck(w http.ResponseWriter, r *http.Request) {
	active := true
	domains, err := s.domains.List(r.Context(), &active)
	if err != nil {
		s.logger.Error("list domains failed", "error", err)
		respondError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to list domains")
		return
	}
	var keys []dkimKey
	for _, d := range domains {
		if !d.DKIMEnabled || d.DKIMKeyPath == nil || *d.DKIMKeyPath == "" {
			continue
		}
		pub, err := dkim.ReadPublicKey(*d.DKIMKeyPath)
		if err != nil {
			s.logger.Warn("system mail check: DKIM key unreadable", "domain", d.Name, "error", err)
			continue // rspamd can't sign with it either
		}
		keys = append(keys, dkimKey{domain: d.Name, selector: d.DKIMSelector, public: base64.StdEncoding.EncodeToString(pub)})
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	respond(w, r, http.StatusOK, checkSystemMail(ctx, publicDNSResolver, s.hostname, keys))
}

// dkimKey is a hosted domain's DKIM key: what rspamd signs with.
type dkimKey struct {
	domain, selector string
	public           string // base64 DER, as published in p=
}

// checkSystemMail works out whether mail from noreply@<hostname> would pass
// DMARC. The server is assumed to send from the public address its hostname
// resolves to.
func checkSystemMail(ctx context.Context, dns systemMailDNS, hostname string, keys []dkimKey) systemMailResponse {
	host := strings.ToLower(strings.TrimSuffix(hostname, "."))
	res := systemMailResponse{From: "noreply@" + host}

	spf, hasSPF := systemMailSPF(ctx, dns, host)
	if spf == spfPass {
		res.Status = "pass"
		res.Detail = "The SPF record for " + host + " covers this server."
		return res
	}
	policy, policyKnown := systemMailDMARC(ctx, dns, host)
	signed := dkimUnknown // the policy decides which signatures count
	if policyKnown {
		signed = systemMailDKIM(ctx, dns, host, keys, policy)
	}
	if signed == dkimYes {
		res.Status = "pass"
		res.Detail = "System emails are DKIM-signed by a domain hosted on this server."
		return res
	}

	switch {
	case spf == spfLookupFailed || signed == dkimUnknown:
		res.Status = "warn"
		res.Detail = "Some DNS lookups failed, so this could not be checked. Try again in a few minutes."
		return res
	case spf == spfUnknown:
		res.Status = "warn"
		res.Detail = "The SPF record for " + host + " uses rules this check doesn't follow. Make sure it covers this server."
		return res
	case signed == dkimMaybe:
		res.Status = "warn"
		res.Detail = "System emails may be DKIM-signed by a domain hosted here, but the hostname has no SPF record that covers this server."
	case policy.action == "reject" || policy.action == "quarantine":
		res.Status = "fail"
		res.Detail = "Password reset and alert emails to other mail providers will be rejected or sent to spam: the DMARC policy for " +
			host + " is p=" + policy.action + ", and nothing proves this server may send for it."
	default:
		res.Status = "warn"
		res.Detail = "Nothing proves this server may send system emails for " + host + ", so other mail providers may send them to spam."
	}
	if hasSPF {
		// Other senders may rely on the record that's there, so don't offer a
		// replacement for it.
		res.Detail += " The hostname already has an SPF record that is invalid or doesn't cover this server: add \"a\" to it (before the final \"all\"), and keep a single SPF record."
	} else {
		res.RecordName = host
		res.RecordValue = dkim.HostnameSPFRecord
	}
	return res
}

type spfResult int

const (
	spfFail         spfResult = iota // none, invalid, or doesn't cover the server
	spfPass                          // covers every public address of the hostname
	spfUnknown                       // uses mechanisms that aren't evaluated here
	spfLookupFailed                  // DNS didn't answer
)

// systemMailSPF evaluates the hostname's SPF record for the hostname's own
// public addresses. It handles a, mx, ip4, ip6 and all; anything else that
// comes first (include, redirect, exists, macros) gives spfUnknown rather than a
// guess.
func systemMailSPF(ctx context.Context, dns systemMailDNS, host string) (result spfResult, exists bool) {
	txts, err := lookupOrEmpty(dns.LookupTXT(ctx, host))
	if err != nil {
		return spfLookupFailed, false
	}
	var records []string
	for _, t := range txts {
		t = strings.ToLower(strings.TrimSpace(t))
		if t == "v=spf1" || strings.HasPrefix(t, "v=spf1 ") {
			records = append(records, t)
		}
	}
	if len(records) != 1 {
		return spfFail, len(records) > 0 // RFC 7208: more than one is an error
	}
	terms := strings.Fields(records[0])[1:]
	if !validSPF(terms) {
		return spfFail, true
	}
	addrs, err := publicAddrs(ctx, dns, host)
	if err != nil || len(addrs) == 0 {
		return spfLookupFailed, true
	}
	// Mail can leave from any of them, so all must pass.
	for _, ip := range addrs {
		if res := evalSPF(ctx, dns, host, terms, ip); res != spfPass {
			return res, true
		}
	}
	return spfPass, true
}

// validSPF checks the whole record first: receivers reject one with a syntax
// error anywhere, or with more than ten terms that need DNS, even when an
// earlier term matches (RFC 7208 §4.6). Counting every such term, not just the
// ones evaluated, errs towards reporting a problem.
func validSPF(terms []string) bool {
	lookups := 0
	for _, term := range terms {
		if name, _, ok := strings.Cut(term, "="); ok && !strings.ContainsAny(name, ":/") {
			if name == "redirect" {
				lookups++
			}
			continue
		}
		mech := strings.TrimLeft(term, "+-~?")
		if len(term)-len(mech) > 1 {
			return false
		}
		name, arg, hasArg := strings.Cut(mech, ":")
		switch base, _, _ := strings.Cut(name, "/"); base {
		case "all":
			if mech != "all" {
				return false
			}
		case "ip4", "ip6":
			p, err := parseIPOrPrefix(arg)
			if err != nil || p.Addr().Is4() != (base == "ip4") {
				return false
			}
		case "a", "mx", "ptr":
			if hasArg && arg == "" {
				return false
			}
			lookups++
		case "include", "exists":
			if arg == "" {
				return false
			}
			lookups++
		default:
			return false
		}
	}
	return lookups <= 10
}

func evalSPF(ctx context.Context, dns systemMailDNS, host string, terms []string, ip netip.Addr) spfResult {
	redirect := false
	for _, term := range terms {
		if strings.HasPrefix(term, "redirect=") {
			redirect = true
			continue
		}
		if strings.Contains(term, "=") {
			continue // other modifiers (exp=) don't affect the result
		}
		verdict := spfPass
		switch term[0] {
		case '-', '~', '?':
			verdict = spfFail
			term = term[1:]
		case '+':
			term = term[1:]
		}
		name, arg, _ := strings.Cut(term, ":")
		var matched bool
		switch {
		case term == "all":
			matched = true
		case name == "ip4" || name == "ip6":
			p, err := parseIPOrPrefix(arg)
			if err != nil {
				return spfFail // a syntax error fails the whole record
			}
			matched = p.Contains(ip)
		case term == "a" || term == "mx" || ((name == "a" || name == "mx") && arg != "" && !strings.ContainsAny(arg, "/%")):
			target := host
			if arg != "" {
				target = arg
			}
			targets := []string{target}
			if name == "mx" {
				mxs, err := lookupOrEmpty(dns.LookupMX(ctx, target))
				if err != nil {
					return spfLookupFailed
				}
				targets = nil
				for _, mx := range mxs {
					targets = append(targets, strings.TrimSuffix(mx.Host, "."))
				}
			}
			for _, t := range targets {
				addrs, err := publicAddrs(ctx, dns, t)
				if err != nil {
					return spfLookupFailed
				}
				for _, a := range addrs {
					matched = matched || a == ip
				}
			}
		default:
			return spfUnknown
		}
		if matched {
			return verdict
		}
	}
	if redirect {
		return spfUnknown
	}
	return spfFail // nothing matched: neutral, which is not a pass
}

func parseIPOrPrefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		return netip.ParsePrefix(s)
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// dmarcPolicy is what applies to mail from the hostname.
type dmarcPolicy struct {
	action     string // "none", "quarantine", "reject"; "" when there is none
	strictDKIM bool
	// orgLimit is set when a psd=n record declares this name an organizational
	// domain of its own: signatures from above it don't align.
	orgLimit string
}

// systemMailDMARC finds the policy for mail from host: its own record, or else
// the organizational domain's, where sp= takes precedence over p=. Without a
// public suffix list, the organizational domain is the topmost name with a
// record (the RFC 9989 tree walk), unless psd= says otherwise. known is false
// when DNS didn't answer.
func systemMailDMARC(ctx context.Context, dns systemMailDNS, host string) (policy dmarcPolicy, known bool) {
	own := false
	for name := host; strings.Contains(name, "."); _, name, _ = strings.Cut(name, ".") {
		txts, err := lookupOrEmpty(dns.LookupTXT(ctx, "_dmarc."+name))
		if err != nil {
			return dmarcPolicy{}, false
		}
		tags := dmarcTags(txts)
		if tags == nil {
			continue
		}
		if tags["psd"] == "y" && policy.action != "" {
			break // a public suffix; the name below it is the organization
		}
		if !own {
			policy.action = tags["p"]
			if name != host && tags["sp"] != "" {
				policy.action = tags["sp"]
			}
			if policy.action == "" {
				policy.action = "none"
			}
			policy.strictDKIM = tags["adkim"] == "s"
			own = name == host
		}
		if tags["psd"] == "n" {
			policy.orgLimit = name
			break
		}
	}
	return policy, true
}

// dmarcTags parses the DMARC record among txts, or returns nil. Receivers
// discard all of them when there is more than one.
func dmarcTags(txts []string) map[string]string {
	var found map[string]string
	for _, txt := range txts {
		tags := map[string]string{}
		for i, tag := range strings.Split(txt, ";") {
			k, v, _ := strings.Cut(tag, "=")
			k, v = strings.ToLower(strings.TrimSpace(k)), strings.ToLower(strings.TrimSpace(v))
			if i == 0 && (k != "v" || v != "dmarc1") {
				tags = nil
				break
			}
			tags[k] = v
		}
		if tags == nil {
			continue
		}
		if found != nil {
			return nil
		}
		found = tags
	}
	return found
}

type dkimResult int

const (
	dkimNo dkimResult = iota
	dkimMaybe
	dkimYes
	dkimUnknown // DNS didn't answer
)

// systemMailDKIM reports whether notification mail carries an aligned DKIM
// signature that verifies. Rspamd signs with the key of the closest hosted
// domain at or above the hostname and with the key of its registered domain
// (dkim_signing.conf.tmpl), so example.com signs for mail.example.com. For any
// other hosted parent with three or more labels we can't tell a registered
// domain (example.com.au) from a subdomain that doesn't sign (eu.example.com)
// without a public suffix list, hence dkimMaybe.
func systemMailDKIM(ctx context.Context, dns systemMailDNS, host string, keys []dkimKey, policy dmarcPolicy) dkimResult {
	closest := ""
	for _, k := range keys {
		if d := strings.ToLower(k.domain); isOrUnder(host, d) && len(d) > len(closest) {
			closest = d
		}
	}
	best := dkimNo
	for _, k := range keys {
		d := strings.ToLower(k.domain)
		if !isOrUnder(host, d) || (policy.strictDKIM && host != d) {
			continue
		}
		if policy.orgLimit != "" && !isOrUnder(d, policy.orgLimit) {
			continue
		}
		txts, err := lookupOrEmpty(dns.LookupTXT(ctx, k.selector+"._domainkey."+d))
		if err != nil {
			best = max(best, dkimUnknown)
			continue
		}
		if !publishesKey(txts, k.public) {
			continue // a signature nobody can verify doesn't count
		}
		if d == closest || strings.Count(d, ".") == 1 {
			return dkimYes
		}
		best = max(best, dkimMaybe)
	}
	return best
}

func publishesKey(txts []string, public string) bool {
	for _, txt := range txts {
		for _, tag := range strings.Split(txt, ";") {
			k, v, _ := strings.Cut(tag, "=")
			if strings.TrimSpace(k) == "p" && strings.Join(strings.Fields(v), "") == public {
				return true
			}
		}
	}
	return false
}

// isOrUnder reports whether name is domain or a subdomain of it.
func isOrUnder(name, domain string) bool {
	return name == domain || strings.HasSuffix(name, "."+domain)
}

func publicAddrs(ctx context.Context, dns systemMailDNS, host string) ([]netip.Addr, error) {
	hosts, err := lookupOrEmpty(dns.LookupHost(ctx, host))
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, h := range hosts {
		if firstPublicAddr([]string{h}) == "" {
			continue
		}
		if a, err := netip.ParseAddr(h); err == nil {
			out = append(out, a.Unmap())
		}
	}
	return out, nil
}

// lookupOrEmpty turns "no such record" into an empty result, leaving only
// errors that mean DNS didn't answer.
func lookupOrEmpty[T any](records []T, err error) ([]T, error) {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		return nil, nil
	}
	return records, err
}
