package monitor

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/smtp"
	"net/url"
	"strings"
	"time"

	"github.com/Veltara-Works/vectis/internal/config"
	"github.com/Veltara-Works/vectis/internal/repository"
)

const dedupWindow = 15 * time.Minute

// certRepeat is how often a certificate warning repeats while nothing changes. It
// starts two weeks ahead, so every 15 minutes would be over a thousand emails.
const certRepeat = 24 * time.Hour

// repeatAfter is how long an alert that keeps firing waits until it is sent
// again; 0 sends it every time.
func repeatAfter(service, severity string) time.Duration {
	switch {
	case service == "tls":
		return certRepeat
	case strings.EqualFold(severity, "CRITICAL"):
		return 0
	default:
		return dedupWindow
	}
}

// emailSendTimeout bounds the whole SMTP exchange (dial + envelope + data). The
// monitor loop dispatches alert email synchronously on a single goroutine, so an
// unbounded net/smtp.SendMail against a hung Postfix would stall the ticker and
// every subsequent health check — the exact stall the DB/Valkey checks already
// guard with a 5s context. Bound it here too.
const emailSendTimeout = 15 * time.Second

// alertSeverityTiers are every severity a service health check can raise. The
// resolve helpers clear these for a service so a firing→lower-severity or
// firing→healthy transition never strands the opposite key open (the class of
// bug where checkDiskUsage fired `svc:critical` but only ever resolved a key
// nothing wrote). Keep in sync with the severities passed to Send.
var alertSeverityTiers = []string{"warn", "critical", "error"}

// dedupKeyFor is the single source of truth for an alert's dedup key. Send
// derives the key this way; every Resolve path MUST derive it the same way, so
// the two can't drift. Severity is lower-cased to match the historical scheme.
func dedupKeyFor(service, severity string) string {
	return service + ":" + strings.ToLower(severity)
}

// serviceResolveKeys returns the dedup keys to clear when a service is healthy —
// every severity tier for that service. Pure (no I/O) so the key contract is
// unit-testable without a database.
func serviceResolveKeys(service string) []string {
	keys := make([]string, 0, len(alertSeverityTiers))
	for _, sev := range alertSeverityTiers {
		keys = append(keys, dedupKeyFor(service, sev))
	}
	return keys
}

// serviceResolveKeysExcept returns the sibling dedup keys to clear when a service
// fires at keepSeverity — every tier except the one just raised. Pure so it is
// unit-testable.
func serviceResolveKeysExcept(service, keepSeverity string) []string {
	keep := strings.ToLower(keepSeverity)
	keys := make([]string, 0, len(alertSeverityTiers))
	for _, sev := range alertSeverityTiers {
		if sev == keep {
			continue
		}
		keys = append(keys, dedupKeyFor(service, sev))
	}
	return keys
}

// webhookPayload is the JSON body sent to configured webhook endpoints.
type webhookPayload struct {
	Severity        string `json:"severity"`
	Service         string `json:"service"`
	Message         string `json:"message"`
	Timestamp       string `json:"timestamp"`
	Hostname        string `json:"hostname"`
	ActionTaken     string `json:"action_taken"`
	SuggestedAction string `json:"suggested_action"`
}

// covers reports whether recent still stands for the same alert now: it is open,
// or it was sent so recently that the service is just flapping. After that, an
// alert that comes back is news.
func covers(recent *repository.AlertEntry, now time.Time) bool {
	return recent != nil && (recent.ResolvedAt == nil || now.Sub(recent.SentAt) < dedupWindow)
}

// alertStore is the part of repository.AlertRepo the alerter uses.
type alertStore interface {
	FindRecent(ctx context.Context, dedupKey string, within time.Duration) (*repository.AlertEntry, error)
	Log(ctx context.Context, severity, service, message, dedupKey string) error
	Resolve(ctx context.Context, dedupKey string) (int64, error)
}

// Alerter dispatches alerts via email and/or webhook and records them for
// deduplication.
type Alerter struct {
	alerts     alertStore
	emailCfg   config.AlertEmailConfig
	webhookCfg config.AlertWebhookConfig
	hostname   string
	logger     *slog.Logger
}

// NewAlerter creates a new alert dispatcher. If the email config is
// enabled but SMTPHost is empty, this logs a single warning at startup
// and treats email as disabled — the previous behaviour of dialing
// 127.0.0.1:25 inside the api container always failed silently.
func NewAlerter(alerts *repository.AlertRepo, emailCfg config.AlertEmailConfig, webhookCfg config.AlertWebhookConfig, hostname string, logger *slog.Logger) *Alerter {
	if emailCfg.Enabled && emailCfg.SMTPHost == "" {
		logger.Warn("email alerts enabled but alerts.email.smtp_host is empty — email delivery disabled until set (e.g. 'vectis-postfix:10587')")
	}
	if emailCfg.Enabled && len(emailCfg.Recipients) == 0 {
		logger.Warn("email alerts enabled but alerts.email.recipients is empty — email delivery disabled until set")
	}
	emailCfg.SMTPHost = internalSMTPHost(emailCfg.SMTPHost)
	return &Alerter{
		alerts:     alerts,
		emailCfg:   emailCfg,
		webhookCfg: webhookCfg,
		hostname:   hostname,
		logger:     logger,
	}
}

// internalSMTPHost moves an smtp_host naming the bundled Postfix's port 25 to its
// internal listener. Port 25 refuses to relay, so alerts to an outside address
// would otherwise stop on installs configured before that change.
func internalSMTPHost(addr string) string {
	switch strings.ToLower(strings.TrimSpace(addr)) {
	case "vectis-postfix:25", "postfix:25":
		return "vectis-postfix:10587"
	}
	return addr
}

// EmailReady reports whether email delivery has a chance of succeeding.
// Gate every Send/Resolve path through this so we don't dial an empty
// host or send to zero recipients.
func (a *Alerter) EmailReady() bool {
	return a.emailCfg.Enabled && a.emailCfg.SMTPHost != "" && len(a.emailCfg.Recipients) > 0
}

func (a *Alerter) webhookReady() bool {
	return a.webhookCfg.Enabled && a.webhookCfg.URL != ""
}

// Send dispatches an alert through configured channels and reports whether it
// did. An alert that keeps firing is repeated only as often as repeatAfter says.
func (a *Alerter) Send(ctx context.Context, severity, service, message string) bool {
	dedupKey := dedupKeyFor(service, severity)

	if wait := repeatAfter(service, severity); wait > 0 {
		recent, err := a.alerts.FindRecent(ctx, dedupKey, wait)
		if err != nil {
			a.logger.Error("alert dedup lookup failed", "error", err)
			// Proceed with sending rather than silently dropping.
		} else if covers(recent, time.Now()) {
			a.logger.Debug("alert deduplicated", "dedup_key", dedupKey, "last_sent", recent.SentAt)
			return false
		}
	}

	// Record alert in history.
	if err := a.alerts.Log(ctx, severity, service, message, dedupKey); err != nil {
		a.logger.Error("failed to log alert", "error", err)
	}

	suggestedAction := suggestAction(service)

	// Send via email.
	if a.EmailReady() && !a.sendEmail(severity, service, message, suggestedAction) &&
		repeatAfter(service, severity) > dedupWindow {
		a.Undelivered(ctx, service)
	}

	// Send via webhook.
	if a.webhookReady() {
		a.sendWebhook(ctx, severity, service, message, suggestedAction)
	}

	a.logger.Warn("alert sent",
		"severity", severity,
		"service", service,
		"message", message,
	)
	return true
}

// Undelivered notes that the email about a service could not be sent. An alert that
// repeats once a day is then sent again at one of the next checks instead, unless
// it reached somebody through the webhook.
func (a *Alerter) Undelivered(ctx context.Context, service string) {
	if a.webhookReady() {
		return
	}
	for _, key := range serviceResolveKeys(service) {
		if _, err := a.alerts.Resolve(ctx, key); err != nil {
			a.logger.Error("failed to close an alert that was not delivered", "dedup_key", key, "error", err)
		}
	}
}

// Resolve marks an alert condition as resolved and sends a recovery
// notification through configured channels. Use on a genuine return to health.
func (a *Alerter) Resolve(ctx context.Context, dedupKey string) {
	a.resolve(ctx, dedupKey, true)
}

// resolveSilent clears an alert row WITHOUT a recovery notification. Used for a
// superseded sibling tier (e.g. a CRITICAL that just downgraded to WARN): the
// service is still firing at another tier, so a "now healthy" recovery message
// would be misleading — the operator already got the new-tier alert.
func (a *Alerter) resolveSilent(ctx context.Context, dedupKey string) {
	a.resolve(ctx, dedupKey, false)
}

func (a *Alerter) resolve(ctx context.Context, dedupKey string, notify bool) {
	resolved, err := a.alerts.Resolve(ctx, dedupKey)
	if err != nil {
		a.logger.Error("failed to resolve alert", "dedup_key", dedupKey, "error", err)
		return
	}

	// Nothing was actually firing for this key — the monitor calls the resolve
	// helpers on every healthy check cycle (every 60s), so without this guard we'd
	// log "alert resolved" and fire a recovery email/webhook every minute for a
	// service that never alerted. Only act on a real firing→resolved edge.
	if resolved == 0 {
		return
	}

	if !notify {
		a.logger.Info("alert cleared (superseded by another tier)", "dedup_key", dedupKey)
		return
	}

	parts := strings.SplitN(dedupKey, ":", 2)
	service := dedupKey
	if len(parts) > 0 {
		service = parts[0]
	}

	recoveryMsg := fmt.Sprintf("RESOLVED: %s is now healthy", service)

	if a.EmailReady() {
		a.sendEmail("INFO", service, recoveryMsg, "No action required.")
	}

	if a.webhookReady() {
		a.sendWebhook(ctx, "INFO", service, recoveryMsg, "No action required.")
	}

	a.logger.Info("alert resolved", "dedup_key", dedupKey)
}

// ResolveService clears every severity tier for a service — the correct call on
// a healthy check cycle, since it doesn't need to know which tier (if any) was
// firing. Each Resolve is a no-op (no recovery notification) when its key isn't
// active, so calling this every cycle is cheap.
func (a *Alerter) ResolveService(ctx context.Context, service string) {
	for _, key := range serviceResolveKeys(service) {
		a.Resolve(ctx, key)
	}
}

// ResolveServiceExcept clears the sibling tiers for a service when it fires at
// keepSeverity, so a critical→warn (or warn→error) transition without an
// intervening healthy cycle never leaves the previous, now-superseded alert
// stuck open. The clear is SILENT (no "now healthy" recovery notification) —
// the service is still firing at keepSeverity, not healthy.
func (a *Alerter) ResolveServiceExcept(ctx context.Context, service, keepSeverity string) {
	for _, key := range serviceResolveKeysExcept(service, keepSeverity) {
		a.resolveSilent(ctx, key)
	}
}

// sendEmail sends an alert to alerts.email.smtp_host (normally the bundled
// Postfix's internal listener, vectis-postfix:10587).
// sendEmail reports whether the mail server took the email.
func (a *Alerter) sendEmail(severity, service, message, suggestedAction string) bool {
	from := fmt.Sprintf("vectis@%s", a.hostname)
	subject := fmt.Sprintf("[Vectis %s] %s — %s", severity, service, a.hostname)

	body := fmt.Sprintf(
		"Severity:  %s\nService:   %s\nHostname:  %s\nTime:      %s\n\n%s\n\nSuggested action: %s\n",
		severity, service, a.hostname,
		time.Now().UTC().Format(time.RFC3339),
		message, suggestedAction,
	)

	msg := fmt.Sprintf(
		"From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n%s",
		from,
		strings.Join(a.emailCfg.Recipients, ", "),
		subject,
		time.Now().UTC().Format(time.RFC1123Z),
		body,
	)

	if err := sendMailWithTimeout(a.emailCfg.SMTPHost, from, a.emailCfg.Recipients, []byte(msg), emailSendTimeout); err != nil {
		a.logger.Error("failed to send alert email",
			"error", err,
			"recipients", a.emailCfg.Recipients,
		)
		return false
	}
	return true
}

// sendMailWithTimeout is a deadline-bounded replacement for smtp.SendMail (which
// has no timeout). The monitor dispatches alert email inline on its single loop
// goroutine, so a hung SMTP server must not be able to block the exchange
// indefinitely. Postfix on the internal network needs no auth/TLS, so this is a
// plain unauthenticated submission with a hard deadline over the whole session.
func sendMailWithTimeout(addr, from string, to []string, msg []byte, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return fmt.Errorf("dial %s: %w", addr, err)
	}
	// Bound every subsequent read/write on the connection to the same deadline.
	if err := conn.SetDeadline(deadline); err != nil {
		_ = conn.Close()
		return fmt.Errorf("set deadline: %w", err)
	}

	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("smtp handshake: %w", err)
	}
	defer c.Close()

	if err := c.Mail(from); err != nil {
		return fmt.Errorf("MAIL FROM: %w", err)
	}
	for _, rcpt := range to {
		if err := c.Rcpt(rcpt); err != nil {
			return fmt.Errorf("RCPT TO %s: %w", rcpt, err)
		}
	}
	w, err := c.Data()
	if err != nil {
		return fmt.Errorf("DATA: %w", err)
	}
	if _, err := w.Write(msg); err != nil {
		return fmt.Errorf("write body: %w", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("close body: %w", err)
	}
	return c.Quit()
}

// sendWebhook POSTs the alert payload to the configured webhook URL.
func (a *Alerter) sendWebhook(ctx context.Context, severity, service, message, suggestedAction string) {
	payload := webhookPayload{
		Severity:        severity,
		Service:         service,
		Message:         message,
		Timestamp:       time.Now().UTC().Format(time.RFC3339),
		Hostname:        a.hostname,
		ActionTaken:     "Alert sent. No automated recovery for runtime failures.",
		SuggestedAction: suggestedAction,
	}

	data, err := json.Marshal(payload)
	if err != nil {
		a.logger.Error("failed to marshal webhook payload", "error", err)
		return
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.webhookCfg.URL, bytes.NewReader(data))
	if err != nil {
		a.logger.Error("failed to create webhook request", "error", err)
		return
	}
	req.Header.Set("Content-Type", "application/json")

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		a.logger.Error("failed to send webhook alert", "error", err, "url", redactWebhookURL(a.webhookCfg.URL))
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 300 {
		a.logger.Error("webhook returned non-success status",
			"status", resp.StatusCode,
			"url", redactWebhookURL(a.webhookCfg.URL),
		)
	}
}

// redactWebhookURL returns just scheme://host for logging, dropping the path,
// query, and any userinfo. For a Slack incoming webhook
// (hooks.slack.com/services/T…/B…/<secret>) or any token-in-URL sink, the URL
// itself IS the bearer credential, so logging it verbatim on every send failure
// leaked the secret to anyone with log-read access (MON-1, CWE-532).
func redactWebhookURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "<redacted>"
	}
	return u.Scheme + "://" + u.Host + "/<redacted>"
}

// suggestAction returns a human-readable suggestion for the given service.
func suggestAction(service string) string {
	// container-<svc> alerts (checkContainerHealth) are about the container being
	// down/unreachable; point at the underlying service's logs.
	if rest, ok := strings.CutPrefix(service, "container-"); ok {
		return "Check container status and logs: vectis logs " + rest
	}
	switch service {
	case "disk-postgres":
		return "Free disk space or expand the Postgres data volume"
	case "postfix":
		return "Check logs: vectis logs postfix"
	case "dovecot":
		return "Check logs: vectis logs dovecot"
	case "rspamd":
		return "Check logs: vectis logs rspamd"
	case "clamav":
		return "Check logs: vectis logs clamav"
	case "postgres":
		return "Check database status and connection pool"
	case "valkey":
		return "Check Valkey status: docker compose exec valkey valkey-cli PING"
	case "valkey-memory":
		return "Check what is using Valkey memory: docker exec -it vectis-valkey valkey-cli --askpass INFO memory " +
			"(enter valkey.password from /etc/vectis/secrets.yaml at the prompt); a larger resources.profile raises its limit"
	case "disk":
		return "Free disk space or expand volume"
	case "queue":
		return "Check mail queue: docker exec vectis-postfix postqueue -p"
	case "tls":
		return "Check the certificate: vectis tls status. With Let's Encrypt, the reason a renewal failed is in: vectis logs traefik"
	case "backup", "backup-run":
		return "Check backup status and logs: vectis backup list; vectis logs api"
	default:
		return "Check service logs: vectis logs " + service
	}
}
