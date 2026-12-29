package monitor

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	vectistls "github.com/Veltara-Works/vectis/internal/tls"
)

const (
	// Looking at the certificates is a connection to each service and a line in
	// its log, so once an hour has to do; sooner while one of them can't be reached.
	certCheckInterval = time.Hour
	certRetryInterval = 5 * time.Minute
	// certFirstLook gives the services time to start when the whole server does.
	certFirstLook = 2 * time.Minute
	// certGrace is how long a temporary certificate or a service that doesn't
	// answer is normal: a new server waits for its first certificate, and services
	// restart.
	certGrace = 3 * time.Hour
)

// CertResult is what one TLS port presented when the monitor last looked.
type CertResult struct {
	Listener vectistls.Listener
	Cert     *vectistls.ServedCert // nil if there was no answer
	Err      error
	since    time.Time // since when there has been no real certificate to see; zero if there is one
}

// Certs returns what the TLS ports presented when the monitor last looked, or
// nil if it hasn't yet.
func (m *Monitor) Certs() []CertResult {
	if p := m.certs.Load(); p != nil {
		return *p
	}
	return nil
}

// SetCertNotifier installs a callback that gets each certificate warning the
// alerter records, for installs without email alerts. Call before Start.
func (m *Monitor) SetCertNotifier(fn func(message string)) {
	m.certNotify = fn
}

// checkCerts looks at the certificate each TLS port presents and warns before it
// expires. The api reaches the services over the networks it shares with them, so
// it needs no access to the certificate files, and the whole way is covered:
// issued, copied and loaded (#430).
func (m *Monitor) checkCerts(ctx context.Context, force bool) {
	if len(m.cfg.CertListeners) == 0 {
		return
	}
	m.certRun.Lock()
	defer m.certRun.Unlock()
	now := m.now()
	if !force && now.Before(m.certNext) {
		return
	}

	results := make([]CertResult, len(m.cfg.CertListeners))
	var wg sync.WaitGroup
	for i, l := range m.cfg.CertListeners {
		wg.Go(func() {
			cert, err := m.fetchCert(ctx, l, m.cfg.Hostname)
			results[i] = CertResult{Listener: l, Cert: cert, Err: err}
		})
	}
	wg.Wait()

	m.certNext = now.Add(certCheckInterval)
	temporaryOK := m.cfg.CertTemporaryOK != nil && m.cfg.CertTemporaryOK()
	previous := m.Certs()
	for i := range results {
		r := &results[i]
		if r.Err != nil {
			m.certNext = now.Add(certRetryInterval)
		} else if !r.Cert.Temporary || temporaryOK {
			continue
		}
		r.since = now
		if i < len(previous) && !previous[i].since.IsZero() {
			r.since = previous[i].since
		} else if r.Err != nil {
			m.logger.Info("could not look at a TLS certificate", "port", r.Listener.Name, "error", r.Err)
		}
	}
	m.certs.Store(&results)

	v := evalCerts(results, m.cfg.Hostname, now, m.cfg.CertWarnDays, temporaryOK)
	switch {
	case v.severity != "":
		if m.alerter.Send(ctx, v.severity, "tls", v.message) && m.certNotify != nil {
			m.certNotify(v.message)
		}
		m.alerter.ResolveServiceExcept(ctx, "tls", v.severity)
	case v.healthy:
		m.alerter.ResolveService(ctx, "tls")
	}
}

type certVerdict struct {
	severity, message string // empty if there is nothing to report
	healthy           bool   // every port presents a certificate that lasts
}

// evalCerts decides what to report; the most serious finding wins. Findings that
// are still normal (see certGrace) are neither reported nor healthy.
func evalCerts(results []CertResult, hostname string, now time.Time, warnDays int, temporaryOK bool) certVerdict {
	var expired, soon, temporary, silent []CertResult
	healthy := true
	for _, r := range results {
		overdue := !r.since.IsZero() && now.Sub(r.since) >= certGrace
		switch {
		case r.Err != nil:
			healthy = false
			if overdue {
				silent = append(silent, r)
			}
		case r.Cert.Temporary:
			if temporaryOK {
				continue
			}
			healthy = false
			if overdue {
				temporary = append(temporary, r)
			}
		case !now.Before(r.Cert.NotAfter):
			expired = append(expired, r)
		case r.Cert.ExpiresSoon(now, warnDays):
			soon = append(soon, r)
		}
	}

	switch {
	case len(expired) > 0:
		return certVerdict{severity: "CRITICAL", message: fmt.Sprintf(
			"The TLS certificate for %s expired on %s. Browsers and mail apps refuse to connect. Affected: %s.",
			hostname, firstExpiry(expired).Format("2 January 2006"), ports(expired))}
	case len(soon) > 0:
		end := firstExpiry(soon)
		return certVerdict{severity: "WARN", message: fmt.Sprintf(
			"The TLS certificate for %s expires %s, on %s, and hasn't been renewed. Affected: %s.",
			hostname, inDays(end.Sub(now)), end.Format("2 January 2006"), ports(soon))}
	case len(temporary) > 0:
		return certVerdict{severity: "WARN", message: fmt.Sprintf(
			"There is no TLS certificate for %s yet, only a temporary one that browsers and mail apps warn about. Affected: %s.",
			hostname, ports(temporary))}
	case len(silent) > 0:
		return certVerdict{severity: "WARN", message: fmt.Sprintf(
			"The TLS certificate for %s can't be checked, because there is no answer from: %s. Last error: %v",
			hostname, ports(silent), silent[0].Err)}
	}
	return certVerdict{healthy: healthy}
}

func firstExpiry(results []CertResult) time.Time {
	first := results[0].Cert.NotAfter
	for _, r := range results[1:] {
		if r.Cert.NotAfter.Before(first) {
			first = r.Cert.NotAfter
		}
	}
	return first.UTC()
}

// ports lists the affected ports, e.g. "smtp (465), imap (993)": if only some are
// affected, the others already have a new certificate.
func ports(results []CertResult) string {
	names := make([]string, len(results))
	for i, r := range results {
		names[i] = fmt.Sprintf("%s (%s)", r.Listener.Name, r.Listener.Port())
	}
	return strings.Join(names, ", ")
}

func inDays(left time.Duration) string {
	switch days := int(left.Hours() / 24); days {
	case 0:
		return "in less than a day"
	case 1:
		return "in 1 day"
	default:
		return fmt.Sprintf("in %d days", days)
	}
}
