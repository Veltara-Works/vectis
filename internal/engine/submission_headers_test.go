package engine

import (
	"strings"
	"testing"
)

// renderPostfixFiles renders the templates and returns the files this feature
// touches, so each test can assert on them without repeating the plumbing.
func renderPostfixFiles(t *testing.T, mutate func(*TemplateData)) (master, checks, compose string) {
	t.Helper()
	data := testData()
	if mutate != nil {
		mutate(data)
	}
	files, err := Generate(data)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	for _, f := range files {
		switch f.RelPath {
		case "postfix/master.cf":
			master = string(f.Content)
		case "postfix/submission_header_checks":
			checks = string(f.Content)
		case "docker-compose.yml":
			compose = string(f.Content)
		}
	}
	if master == "" || checks == "" {
		t.Fatal("expected postfix/master.cf and postfix/submission_header_checks to be rendered")
	}
	return master, checks, compose
}

// Default ON: an install with no strip_submission_client_headers key (nil
// pointer) must get the sanitisation, so existing installs stop leaking the
// tenant's client IP to recipients on upgrade.
func TestSubmissionHeaderStrip_DefaultOn(t *testing.T) {
	master, checks, compose := renderPostfixFiles(t, nil)

	if !strings.Contains(master, "submission-cleanup unix") {
		t.Error("master.cf is missing the submission-cleanup service")
	}
	if got := strings.Count(master, "-o cleanup_service_name=submission-cleanup"); got != 3 {
		t.Errorf("cleanup_service_name wired to %d listeners, want 3 (submission, smtps AND the internal API listener)", got)
	}
	if !strings.Contains(master, "-o header_checks=regexp:/etc/postfix/submission_header_checks") {
		t.Error("submission-cleanup does not apply the header_checks map")
	}
	if !strings.Contains(checks, "REPLACE Received: from [redacted]") {
		t.Error("sanitising REPLACE rule missing")
	}
	if !strings.Contains(checks, "/^X-Originating-IP:/ IGNORE") {
		t.Error("X-Originating-IP rule missing")
	}
	if !strings.Contains(checks, "/^Authentication-Results:/ IGNORE") {
		t.Error("Authentication-Results rule missing")
	}
	if compose != "" && !strings.Contains(compose, "/etc/postfix/submission_header_checks:ro") {
		t.Error("header_checks file is not mounted into the postfix container")
	}
}

// The map MUST be regexp:, never pcre: — the vectis-postfix image does not ship
// postfix-pcre, so a pcre map fails to load and takes submission down with it.
func TestSubmissionHeaderStrip_UsesRegexpNotPcre(t *testing.T) {
	master, _, _ := renderPostfixFiles(t, nil)
	if strings.Contains(master, "pcre:/etc/postfix/submission_header_checks") {
		t.Fatal("header_checks uses pcre: — the postfix image has no postfix-pcre; must be regexp:")
	}
}

// Inbound :25 must keep the DEFAULT cleanup service. Applying these rules there
// would strip inbound Received chains and break hop-count loop detection.
func TestSubmissionHeaderStrip_InboundPort25Untouched(t *testing.T) {
	master, _, _ := renderPostfixFiles(t, nil)
	lines := strings.Split(master, "\n")
	for i, l := range lines {
		if !strings.HasPrefix(l, "smtp      inet") {
			continue
		}
		for _, o := range lines[i+1:] {
			if !strings.HasPrefix(o, "  -o ") {
				break
			}
			if strings.Contains(o, "cleanup_service_name") {
				t.Fatal("inbound smtp (:25) was wired to submission-cleanup — would break inbound trace + loop detection")
			}
		}
	}
}

// Fail closed: the catch-all IGNORE must come AFTER the REPLACE, because
// Postfix stops at the first matching rule. Reversed, nothing would ever be
// sanitised; missing, an unmatched Received would reach the recipient intact.
func TestSubmissionHeaderStrip_FailsClosed(t *testing.T) {
	_, checks, _ := renderPostfixFiles(t, nil)
	replaceAt := strings.Index(checks, "REPLACE Received: from [redacted]")
	ignoreAt := strings.Index(checks, "/^Received:/ IGNORE")
	if replaceAt < 0 || ignoreAt < 0 {
		t.Fatal("expected both a REPLACE and a catch-all IGNORE for Received")
	}
	if ignoreAt < replaceAt {
		t.Fatal("catch-all IGNORE precedes the REPLACE — Postfix stops at the first match, so nothing would ever be sanitised")
	}
}

// The REPLACE must keep the "by <us> (Postfix) with <proto>" hop, so the
// message still carries the trace information RFC 5321 s4.4 requires. A rule
// that deleted the whole header would be simpler but is a spec deviation for
// no privacy gain — our hostname is already public via MX/SPF/DKIM.
func TestSubmissionHeaderStrip_PreservesTraceHop(t *testing.T) {
	_, checks, _ := renderPostfixFiles(t, nil)
	if !strings.Contains(checks, "REPLACE Received: from [redacted] by $1 (Postfix) with $2") {
		t.Error("REPLACE does not preserve the 'by <host> (Postfix) with <proto>' trace hop")
	}
}

// Opt-out must remove the wiring entirely, not just the rules.
func TestSubmissionHeaderStrip_Disabled(t *testing.T) {
	off := false
	master, checks, compose := renderPostfixFiles(t, func(d *TemplateData) {
		d.Postfix.StripSubmissionClientHeaders = &off
	})
	if strings.Contains(master, "submission-cleanup") {
		t.Error("submission-cleanup still wired while disabled")
	}
	if strings.Contains(checks, "IGNORE") || strings.Contains(checks, "REPLACE") {
		t.Error("rules still active while disabled")
	}
	// Still mounted, so toggling never needs a compose/mount change.
	if compose != "" && !strings.Contains(compose, "/etc/postfix/submission_header_checks:ro") {
		t.Error("file should stay mounted even when disabled, to avoid a mount change on toggle")
	}
}

// masterService returns the -o option lines of the master.cf service whose line
// starts with prefix, or nil when there is no such service.
func masterService(master, prefix string) []string {
	lines := strings.Split(master, "\n")
	for i, l := range lines {
		if !strings.HasPrefix(l, prefix) {
			continue
		}
		opts := []string{}
		for _, o := range lines[i+1:] {
			if !strings.HasPrefix(o, "  -o ") {
				break
			}
			opts = append(opts, strings.TrimPrefix(o, "  -o "))
		}
		return opts
	}
	return nil
}

// The send API submits on an internal 10587 listener (#227) so its mail gets
// the same trace sanitisation as authenticated submission. The listener must
// trust only mynetworks, offer no AUTH, and use the submission cleanup service.
func TestInternalSubmissionListener(t *testing.T) {
	master, _, compose := renderPostfixFiles(t, nil)
	opts := masterService(master, "10587     inet")
	if opts == nil {
		t.Fatal("master.cf has no internal 10587 smtpd listener")
	}
	want := []string{
		"smtpd_sasl_auth_enable=no",
		"smtpd_client_restrictions=permit_mynetworks,reject",
		"smtpd_relay_restrictions=permit_mynetworks,reject",
		"smtpd_recipient_restrictions=permit_mynetworks,reject",
		"cleanup_service_name=submission-cleanup",
	}
	for _, w := range want {
		found := false
		for _, o := range opts {
			if o == w {
				found = true
			}
		}
		if !found {
			t.Errorf("10587 listener is missing -o %s (has %v)", w, opts)
		}
	}
	// Internal only: it must never be published on the host.
	if strings.Contains(compose, "10587") {
		t.Error("docker-compose.yml mentions 10587; the internal listener must not be published")
	}
}

// Port 25 must not relay for any client address, and must not be published on
// IPv6: Docker hands IPv6 clients to Postfix with the bridge gateway's address,
// which is inside mynetworks, so either one alone made an open relay.
func TestPort25IsNotARelay(t *testing.T) {
	master, _, compose := renderPostfixFiles(t, nil)
	opts := masterService(master, "smtp      inet")
	want := map[string]bool{
		"smtpd_relay_restrictions=reject_unauth_destination":                                     false,
		"smtpd_recipient_restrictions=reject_unauth_destination,reject_unknown_recipient_domain": false,
	}
	for _, o := range opts {
		if _, ok := want[o]; ok {
			want[o] = true
		}
		if strings.Contains(o, "permit_mynetworks") {
			t.Errorf("port 25 trusts client addresses: -o %s", o)
		}
	}
	for o, found := range want {
		if !found {
			t.Errorf("port 25 is missing -o %s (has %v)", o, opts)
		}
	}
	postfix := serviceBlock(compose, "postfix")
	if !strings.Contains(postfix, `- "0.0.0.0:25:25"`) || strings.Contains(postfix, `- "25:25"`) {
		t.Error("port 25 must be published on IPv4 only")
	}
}

// With stripping disabled the listener still exists (the API always submits on
// it) but uses the default cleanup service, exactly like submission/smtps.
func TestInternalSubmissionListener_StripDisabled(t *testing.T) {
	off := false
	master, _, _ := renderPostfixFiles(t, func(d *TemplateData) {
		d.Postfix.StripSubmissionClientHeaders = &off
	})
	opts := masterService(master, "10587     inet")
	if opts == nil {
		t.Fatal("10587 listener missing while stripping is disabled; the send API would fall back to :25")
	}
	for _, o := range opts {
		if strings.HasPrefix(o, "cleanup_service_name=") {
			t.Errorf("10587 listener sets %s while stripping is disabled", o)
		}
	}
}

// Operator-configured extras are opt-in and emitted verbatim as IGNORE rules.
func TestSubmissionHeaderStrip_ExtraHeaders(t *testing.T) {
	_, base, _ := renderPostfixFiles(t, nil)
	if strings.Contains(base, "X-Mailer") || strings.Contains(base, "User-Agent") {
		t.Error("X-Mailer/User-Agent stripped by default — they are author content and must be opt-in")
	}
	_, checks, _ := renderPostfixFiles(t, func(d *TemplateData) {
		d.Postfix.StripSubmissionExtraHeaders = []string{"X-Mailer", "User-Agent"}
	})
	for _, h := range []string{"/^X-Mailer:/ IGNORE", "/^User-Agent:/ IGNORE"} {
		if !strings.Contains(checks, h) {
			t.Errorf("missing configured rule %q", h)
		}
	}
}

// rspamd stamps "Authentication-Results: ORIGINATING; auth=pass
// smtp.auth=<SASL user> smtp.mailfrom=..." during submission, and it reaches
// every recipient — publishing the tenant's submission credential identity.
//
// This was NOT visible in a delivered test message: a receiving MTA strips
// Authentication-Results it does not trust before writing to the mailbox, so an
// end-to-end check reads clean while the transmitted bytes are not. It was found
// by reading the Postfix queue file directly. Regression-guard it here rather
// than relying on an end-to-end probe that cannot see it.
func TestSubmissionHeaderStrip_AuthenticationResults(t *testing.T) {
	_, checks, _ := renderPostfixFiles(t, nil)

	if !strings.Contains(checks, "/^Authentication-Results:/ IGNORE") {
		t.Fatal("Authentication-Results is not stripped on the submission path — the SASL username leaks to every recipient")
	}
	// Unconditional, not scoped to the ORIGINATING authserv-id: a
	// client-supplied Authentication-Results must not be forwarded either, since
	// a receiver may read it as its own resolver's verdict.
	//
	// Scan RULE lines only — the surrounding comment names ORIGINATING to explain
	// where the header comes from, and that is not a scoping bug.
	for _, line := range strings.Split(checks, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.Contains(line, "Authentication-Results") && strings.Contains(line, "ORIGINATING") {
			t.Errorf("rule is scoped to the ORIGINATING authserv-id, so a client-supplied header would survive: %q", line)
		}
	}
}

// The inbound :25 path must KEEP Authentication-Results — spam scoring and the
// Junk sieve depend on it. Only the submission-cleanup service applies the map.
func TestSubmissionHeaderStrip_InboundAuthResultsUntouched(t *testing.T) {
	master, _, _ := renderPostfixFiles(t, nil)

	// The default cleanup service (used by :25) must carry no header_checks
	// override; only submission-cleanup does.
	if got := strings.Count(master, "-o header_checks=regexp:/etc/postfix/submission_header_checks"); got != 1 {
		t.Errorf("header_checks map applied by %d services, want exactly 1 (submission-cleanup only)", got)
	}
}
