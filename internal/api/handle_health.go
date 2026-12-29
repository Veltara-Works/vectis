package api

import (
	"net/http"
	"time"

	"github.com/Veltara-Works/vectis/internal/monitor"
	"github.com/Veltara-Works/vectis/internal/version"
)

type healthResponse struct {
	Status   string                   `json:"status"`
	Version  string                   `json:"version"`
	Services map[string]serviceHealth `json:"services"`
	TLS      *tlsHealth               `json:"tls,omitempty"`
}

type serviceHealth struct {
	Status     string `json:"status"`
	ResponseMs int64  `json:"response_ms"`
	Error      string `json:"error,omitempty"` // why a probed service is unhealthy
}

// tlsHealth describes the certificates that web and mail present.
type tlsHealth struct {
	Web  *certHealth `json:"web,omitempty"`
	Mail *certHealth `json:"mail,omitempty"`
}

type certHealth struct {
	Status   string `json:"status"` // valid, expiring, temporary or expired
	Subject  string `json:"subject,omitempty"`
	DaysLeft int    `json:"days_left,omitempty"`
}

// dependencyHealth pings the api's own dependencies, Postgres and Valkey;
// these alone decide the overall status. Overridable in tests.
func (s *Server) dependencyHealth(r *http.Request) map[string]serviceHealth {
	if s.pingDeps != nil {
		return s.pingDeps(r.Context())
	}
	services := make(map[string]serviceHealth, 2)

	pgStart := time.Now()
	if err := s.db.Ping(r.Context()); err != nil {
		services["postgres"] = serviceHealth{Status: "unhealthy", ResponseMs: time.Since(pgStart).Milliseconds()}
	} else {
		services["postgres"] = serviceHealth{Status: "healthy", ResponseMs: time.Since(pgStart).Milliseconds()}
	}

	vkStart := time.Now()
	cmd := s.vk.B().Ping().Build()
	if err := s.vk.Do(r.Context(), cmd).Error(); err != nil {
		services["valkey"] = serviceHealth{Status: "unhealthy", ResponseMs: time.Since(vkStart).Milliseconds()}
	} else {
		services["valkey"] = serviceHealth{Status: "healthy", ResponseMs: time.Since(vkStart).Milliseconds()}
	}
	return services
}

// tlsHealthFrom sums up what the TLS ports presented: web on its own, and the
// worse of SMTP and IMAP as mail. A port that didn't answer is left out.
func tlsHealthFrom(results []monitor.CertResult, now time.Time) *tlsHealth {
	rank := map[string]int{"valid": 0, "expiring": 1, "temporary": 2, "expired": 3}
	var h tlsHealth
	for _, r := range results {
		if r.Cert == nil {
			continue
		}
		c := &certHealth{Status: "valid", Subject: r.Cert.Subject, DaysLeft: int(r.Cert.NotAfter.Sub(now).Hours() / 24)}
		switch {
		case r.Cert.Temporary:
			c.Status = "temporary"
		case !now.Before(r.Cert.NotAfter):
			c.Status = "expired"
		case r.Cert.ExpiresSoon(now, monitor.DefaultConfig().CertWarnDays):
			c.Status = "expiring"
		}
		if r.Listener.Name == "web" {
			h.Web = c
		} else if h.Mail == nil || rank[c.Status] > rank[h.Mail.Status] ||
			(c.Status == h.Mail.Status && c.DaysLeft < h.Mail.DaysLeft) {
			h.Mail = c
		}
	}
	if h.Web == nil && h.Mail == nil {
		return nil
	}
	return &h
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	// Copy into a map this request owns: probe rows are added below, and the
	// dependency map may be shared (a test fixture, or a future cache).
	services := make(map[string]serviceHealth)
	overall := "healthy"
	for name, h := range s.dependencyHealth(r) {
		services[name] = h
		if h.Status != "healthy" {
			overall = "degraded"
		}
	}

	// Mail services, probed over the network (#264), only when asked
	// (?probes=1, as the dashboard does): the container healthcheck calls this
	// endpoint every few seconds and shouldn't open mail connections. They
	// add per-service rows but never change the overall status, which the
	// api's own healthcheck reads, so a postfix blip can't mark the api
	// unhealthy.
	if s.serviceProbes != nil && r.URL.Query().Get("probes") == "1" {
		for name, h := range s.serviceProbes.Results(r.Context()) {
			services[name] = h
		}
	}

	// The certificates as the monitor saw them last (hourly): this endpoint is
	// called every few seconds and opens no connections for them.
	var tlsInfo *tlsHealth
	if s.monitor != nil {
		tlsInfo = tlsHealthFrom(s.monitor.Certs(), time.Now())
	}

	status := http.StatusOK
	if overall != "healthy" {
		status = http.StatusServiceUnavailable
	}

	respond(w, r, status, healthResponse{
		Status:   overall,
		Version:  version.Version,
		Services: services,
		TLS:      tlsInfo,
	})
}
