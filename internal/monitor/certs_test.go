package monitor

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Veltara-Works/vectis/internal/config"
	"github.com/Veltara-Works/vectis/internal/repository"
	vectistls "github.com/Veltara-Works/vectis/internal/tls"
)

// memAlerts is an alertStore in memory.
type memAlerts struct {
	rows []repository.AlertEntry
	now  func() time.Time
}

func (m *memAlerts) FindRecent(_ context.Context, key string, within time.Duration) (*repository.AlertEntry, error) {
	for i := len(m.rows) - 1; i >= 0; i-- {
		if r := m.rows[i]; r.DedupKey == key && r.SentAt.After(m.now().Add(-within)) {
			return &r, nil
		}
	}
	return nil, nil
}

func (m *memAlerts) Log(_ context.Context, severity, service, message, key string) error {
	m.rows = append(m.rows, repository.AlertEntry{Severity: severity, Service: service, Message: message, DedupKey: key, SentAt: m.now()})
	return nil
}

func (m *memAlerts) Resolve(_ context.Context, key string) (n int64, _ error) {
	for i := range m.rows {
		if m.rows[i].DedupKey == key && m.rows[i].ResolvedAt == nil {
			at := m.now()
			m.rows[i].ResolvedAt = &at
			n++
		}
	}
	return n, nil
}

func (m *memAlerts) open() (keys []string) {
	for _, r := range m.rows {
		if r.ResolvedAt == nil {
			keys = append(keys, r.DedupKey)
		}
	}
	return keys
}

const day = 24 * time.Hour

func cert(now time.Time, lifetime, left time.Duration) *vectistls.ServedCert {
	return &vectistls.ServedCert{CertInfo: vectistls.CertInfo{NotBefore: now.Add(left - lifetime), NotAfter: now.Add(left)}}
}

func TestEvalCerts(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	good := cert(now, 90*day, 60*day)
	late := cert(now, 90*day, 9*day+time.Hour)
	gone := cert(now, 90*day, -2*day)
	temp := cert(now, 7*day, -day) // an expired placeholder is still a placeholder
	temp.Temporary = true
	down := errors.New("connection refused")
	type port struct {
		cert *vectistls.ServedCert
		err  error
		ago  time.Duration // how long there has been no real certificate
	}
	tests := []struct {
		name          string
		web, smtp     port
		temporaryOK   bool
		wantSeverity  string
		wantInMessage []string
		wantHealthy   bool
	}{
		{name: "both good", web: port{cert: good}, smtp: port{cert: good}, wantHealthy: true},
		{name: "mail didn't load the new one", web: port{cert: good}, smtp: port{cert: late}, wantSeverity: "WARN",
			wantInMessage: []string{"mail.example.com expires in 9 days, on 6 January 2027", "Affected: smtp (465)."}},
		{name: "expired beats expiring", web: port{cert: late}, smtp: port{cert: gone}, wantSeverity: "CRITICAL",
			wantInMessage: []string{"expired on 26 December 2026", "Affected: smtp (465)."}},
		{name: "new server, certificate on its way", web: port{cert: temp, ago: time.Hour}, smtp: port{cert: temp, ago: time.Hour}},
		{name: "still temporary after three hours", web: port{cert: temp, ago: 3 * time.Hour}, smtp: port{cert: temp, ago: 3 * time.Hour}, wantSeverity: "WARN",
			wantInMessage: []string{"only a temporary one", "Affected: web (443), smtp (465)."}},
		{name: "temporary for good, without a provider", web: port{cert: temp, ago: 30 * day}, smtp: port{cert: good}, temporaryOK: true, wantHealthy: true},
		{name: "a restart is no news, and no all-clear either", web: port{cert: good}, smtp: port{err: down, ago: time.Minute}},
		{name: "no answer for hours", web: port{cert: good}, smtp: port{err: down, ago: 4 * time.Hour}, wantSeverity: "WARN",
			wantInMessage: []string{"can't be checked", "smtp (465)", "connection refused"}},
		{name: "expiring matters more than no answer", web: port{cert: late}, smtp: port{err: down, ago: 4 * time.Hour}, wantSeverity: "WARN",
			wantInMessage: []string{"expires in 9 days", "Affected: web (443)."}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var results []CertResult
			for i, p := range []port{tt.web, tt.smtp} {
				r := CertResult{Listener: vectistls.Listeners("a", "b", "c")[i], Cert: p.cert, Err: p.err}
				if p.err != nil || p.cert.Temporary {
					r.since = now.Add(-p.ago)
				}
				results = append(results, r)
			}
			got := evalCerts(results, "mail.example.com", now, 14, tt.temporaryOK)
			if got.severity != tt.wantSeverity || got.healthy != tt.wantHealthy {
				t.Fatalf("severity %q, healthy %v (%s); want %q, %v", got.severity, got.healthy, got.message, tt.wantSeverity, tt.wantHealthy)
			}
			for _, want := range tt.wantInMessage {
				if !strings.Contains(got.message, want) {
					t.Errorf("message %q should contain %q", got.message, want)
				}
			}
		})
	}
}

// TestCheckCerts follows one server for weeks: how often it looks, how often it
// warns, and that the warning ends.
func TestCheckCerts(t *testing.T) {
	now := time.Now()
	clock := func() time.Time { return now }
	store := &memAlerts{now: clock}
	alerter := &Alerter{alerts: store, logger: mustLogger()}
	m := New(nil, nil, alerter, Config{CertListeners: vectistls.Listeners("a", "b", "c"), Hostname: "mail.example.com"}, mustLogger())
	m.now = clock

	served := cert(now, 90*day, 16*day)
	var down error
	looks := 0
	m.fetchCert = func(_ context.Context, l vectistls.Listener, hostname string) (*vectistls.ServedCert, error) {
		if l.Name == "web" {
			looks++
		}
		if hostname != "mail.example.com" {
			t.Errorf("asked for %q", hostname)
		}
		return served, down
	}
	var emails []string
	m.SetCertNotifier(func(msg string) { emails = append(emails, msg) })
	run := func(d time.Duration) { // as the monitor does: every minute
		for end := now.Add(d); now.Before(end); now = now.Add(time.Minute) {
			m.checkCerts(t.Context(), false)
		}
	}

	if m.Certs() != nil {
		t.Error("no result expected before the first look")
	}
	run(day)
	if looks != 24 || len(emails) != 0 || len(m.Certs()) != 3 {
		t.Fatalf("first day: %d looks, %d emails, %d results; want 24, 0, 3", looks, len(emails), len(m.Certs()))
	}
	run(2 * day) // the warning starts two weeks ahead
	if len(emails) != 1 || !strings.Contains(emails[0], "expires in 13 days") && !strings.Contains(emails[0], "expires in 14 days") {
		t.Fatalf("after three days: %q, want one warning", emails)
	}
	run(5 * day)
	if len(emails) != 6 {
		t.Fatalf("after five more days: %d emails, want one a day (6)", len(emails))
	}
	served = cert(now, 90*day, 90*day)
	run(2 * time.Hour)
	if open := store.open(); len(open) != 0 {
		t.Fatalf("renewed, but still open: %v", open)
	}

	// Out of reach: looks again sooner, warns after three hours, not before.
	looks, emails, down = 0, nil, errors.New("connection refused")
	run(2 * time.Hour)
	if len(emails) != 0 || looks < 12 {
		t.Fatalf("two hours without an answer: %d emails, %d looks; want none, and one every 5 minutes", len(emails), looks)
	}
	run(3 * time.Hour)
	if len(emails) != 1 || !strings.Contains(emails[0], "connection refused") {
		t.Fatalf("after five hours: %q, want one warning", emails)
	}
	down = nil
	run(10 * time.Minute)
	if open := store.open(); len(open) != 0 {
		t.Fatalf("answers again, but still open: %v", open)
	}

	// Without a certificate provider a temporary certificate is there to stay.
	// Once there is one (config.yaml can change meanwhile), it gets three hours.
	without := true
	m.cfg.CertTemporaryOK = func() bool { return without }
	emails, served = nil, cert(now, 90*day, 90*day)
	served.Temporary = true
	run(3 * day)
	without = false
	run(2 * time.Hour)
	if len(emails) != 0 {
		t.Fatalf("temporary certificate: %q, want no warning yet", emails)
	}
	run(3 * time.Hour)
	if len(emails) != 1 || !strings.Contains(emails[0], "only a temporary one") {
		t.Fatalf("five hours with a provider: %q, want one warning", emails)
	}
	served = cert(now, 90*day, 90*day)

	// A manual run looks at once.
	looks = 0
	m.checkCerts(t.Context(), true)
	if looks != 1 {
		t.Errorf("manual run: %d looks, want 1", looks)
	}
}

// TestSendRepeats pins how often an alert that keeps firing is sent again.
func TestSendRepeats(t *testing.T) {
	now := time.Now()
	store := &memAlerts{now: func() time.Time { return now }}
	a := &Alerter{alerts: store, logger: mustLogger()}
	count := func(service, severity string, every, during time.Duration) (n int) {
		for end := now.Add(during); now.Before(end); now = now.Add(every) {
			if a.Send(t.Context(), severity, service, "x") {
				n++
			}
		}
		return n
	}
	if n := count("tls", "CRITICAL", time.Hour, 3*day); n != 3 {
		t.Errorf("expired certificate: %d alerts in three days, want 3", n)
	}
	if n := count("tls", "WARN", time.Hour, 3*day); n != 3 {
		t.Errorf("expiring certificate: %d alerts in three days, want 3", n)
	}
	if n := count("queue", "WARN", time.Minute, time.Hour); n != 4 {
		t.Errorf("other warnings: %d in an hour, want one every 15 minutes (4)", n)
	}
	if n := count("disk", "CRITICAL", time.Minute, time.Hour); n != 4 {
		t.Errorf("critical alerts: %d in an hour, want one every 15 minutes (4)", n)
	}
	a.Send(t.Context(), "WARN", "backup", "x")
	if !a.Send(t.Context(), "CRITICAL", "backup", "x") {
		t.Error("a service that got worse has to wait")
	}
}

// A certificate warning whose email failed isn't put off for a day.
func TestUndelivered(t *testing.T) {
	mailServer, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := mailServer.Addr().String()
	mailServer.Close() // nobody answers

	store := &memAlerts{now: time.Now}
	a := &Alerter{alerts: store, logger: mustLogger(),
		emailCfg: config.AlertEmailConfig{Enabled: true, SMTPHost: addr, Recipients: []string{"admin@example.com"}}}
	send := func(what, service string, after time.Duration, want bool) {
		t.Helper()
		for i := range store.rows {
			store.rows[i].SentAt = store.rows[i].SentAt.Add(-after)
		}
		if got := a.Send(t.Context(), "WARN", service, "x"); got != want {
			t.Errorf("%s: sent %v, want %v", what, got, want)
		}
	}
	send("certificate", "tls", 0, true)
	send("five minutes later", "tls", 5*time.Minute, false)
	send("an hour later", "tls", time.Hour, true)
	send("two hours later", "tls", time.Hour, true)
	if open := store.open(); len(open) != 0 {
		t.Errorf("still counts as sent: %v", open)
	}
	send("other warning", "queue", 0, true)
	if open := store.open(); len(open) != 1 {
		t.Errorf("other warnings are not affected, open: %v", open)
	}

	a.emailCfg.Enabled = false // the api sends the email itself and reports back
	send("without email alerts", "tls", 24*time.Hour, true)
	a.Undelivered(t.Context(), "tls")
	send("an hour later", "tls", time.Hour, true)
	send("this time it worked", "tls", time.Hour, false)

	hook := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer hook.Close()
	a.emailCfg.Enabled, a.webhookCfg = true, config.AlertWebhookConfig{Enabled: true, URL: hook.URL}
	send("a day later, also through the webhook", "tls", 24*time.Hour, true)
	send("the webhook got it, though the email failed", "tls", time.Hour, false)
}

func TestCovers(t *testing.T) {
	now := time.Now()
	resolved := now.Add(-time.Second)
	tests := []struct {
		name   string
		recent *repository.AlertEntry
		want   bool
	}{
		{"never sent", nil, false},
		{"sent hours ago, still open", &repository.AlertEntry{SentAt: now.Add(-5 * time.Hour)}, true},
		{"resolved, comes back within minutes", &repository.AlertEntry{SentAt: now.Add(-5 * time.Minute), ResolvedAt: &resolved}, true},
		{"resolved, comes back hours later", &repository.AlertEntry{SentAt: now.Add(-5 * time.Hour), ResolvedAt: &resolved}, false},
	}
	for _, tt := range tests {
		if got := covers(tt.recent, now); got != tt.want {
			t.Errorf("%s: %v, want %v", tt.name, got, tt.want)
		}
	}
}
