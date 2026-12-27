package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Veltara-Works/vectis/internal/auth"
	"github.com/Veltara-Works/vectis/internal/mail"
	vectismetrics "github.com/Veltara-Works/vectis/internal/metrics"
	"github.com/Veltara-Works/vectis/internal/repository"
)

type sendRequest struct {
	From        mail.Address      `json:"from"`
	To          []mail.Address    `json:"to"`
	CC          []mail.Address    `json:"cc,omitempty"`
	BCC         []mail.Address    `json:"bcc,omitempty"`
	ReplyTo     *mail.Address     `json:"reply_to,omitempty"`
	Subject     string            `json:"subject"`
	TextBody    string            `json:"text_body,omitempty"`
	HTMLBody    string            `json:"html_body,omitempty"`
	Attachments []mail.Attachment `json:"attachments,omitempty"`
	Headers     map[string]string `json:"headers,omitempty"`
	TrackOpens  bool              `json:"track_opens,omitempty"`
	TrackClicks bool              `json:"track_clicks,omitempty"`
}

type sendResponse struct {
	MessageID string `json:"message_id"`
}

// sendVariant captures the only legitimate differences between the single-send
// and batch-send paths: the audit action recorded and the batch-only metric /
// webhook flag. Everything else — validation, sender-domain authorization, abuse
// control, the SMTP submission and its side effects — is identical and lives in
// sendMessage, so the two entry points can never drift on the auth/abuse rules
// again (the prior drift is audit finding #156).
type sendVariant struct {
	auditAction string // "mail.send" or "mail.batch_send"
	batch       bool   // true → increment BatchMessagesSent and set webhook "batch":true
}

// sendOutcome is the rendered result of one send attempt, in a form both the
// HTTP single-send handler (status + error envelope) and the per-message batch
// handler (code/error fields) can consume. A zero code means success.
type sendOutcome struct {
	messageID  string
	httpStatus int           // 200 on success; the appropriate 4xx/5xx on failure
	code       string        // error code, "" on success
	message    string        // human-readable error, "" on success
	retryAfter time.Duration // > 0: when the caller may retry (sent as Retry-After)
}

func sendOK(messageID string) sendOutcome {
	return sendOutcome{messageID: messageID, httpStatus: http.StatusOK}
}

func sendErr(status int, code, message string) sendOutcome {
	return sendOutcome{httpStatus: status, code: code, message: message}
}

// handleSend accepts a JSON email payload, validates it, and submits to Postfix.
// Requires API key or session auth. Enforces domain ownership. The heavy lifting
// is shared with the batch endpoint via sendMessage.
func (s *Server) handleSend(w http.ResponseWriter, r *http.Request) {
	var req sendRequest
	if err := decodeJSON(r, &req); err != nil {
		respondError(w, r, http.StatusBadRequest, "INVALID_JSON", "Invalid JSON request body")
		return
	}

	adminID := getAdminID(r.Context())
	adminRole := getAdminRole(r.Context())
	apiKeyID := getAPIKeyID(r.Context())
	ip := clientIP(r)

	out := s.sendMessage(r, req, adminID, adminRole, apiKeyID, ip, sendVariant{auditAction: "mail.send"})
	if out.code != "" {
		if out.retryAfter > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(int(out.retryAfter.Round(time.Second).Seconds())))
		}
		respondError(w, r, out.httpStatus, out.code, out.message)
		return
	}
	respond(w, r, http.StatusOK, sendResponse{MessageID: out.messageID})
}

// sendMessage runs the full outbound pipeline for a single message: required-field
// validation, sender-domain authorization (API-key scoping + RBAC), abuse control
// (suspension/rate/spike), the SMTP submission, and the post-send side effects
// (metrics, message storage, domain stats, audit, webhook). It performs no HTTP
// I/O itself — it returns a sendOutcome the caller renders — so handleSend and
// handleBatchSend share one authoritative copy of the rules.
//
// The auth/abuse caller context (adminID, adminRole, apiKeyID, ip) is resolved
// once by the caller and passed in: the batch handler resolves it a single time
// for the whole request rather than re-reading it per message.
// maxRecipientsPerMessage bounds To+CC+BCC on a single send. It sits below
// Postfix's default smtpd_recipient_limit (1000/msg); the per-recipient abuse
// metering (CheckAndRecordN) is the primary outbound-volume control (SEND-2),
// and this is the hard per-message ceiling.
const maxRecipientsPerMessage = 100

func (s *Server) sendMessage(r *http.Request, req sendRequest, adminID, adminRole, apiKeyID, ip string, v sendVariant) sendOutcome {
	ctx := r.Context()
	sent := false // set once Postfix accepts the message; until then a warmup reservation is given back

	// Validate required fields.
	if req.From.Email == "" {
		return sendErr(http.StatusBadRequest, "MISSING_FIELDS", "from.email is required")
	}
	if len(req.To) == 0 {
		return sendErr(http.StatusBadRequest, "MISSING_FIELDS", "at least one recipient in 'to' is required")
	}
	for i, a := range req.To {
		if a.Email == "" {
			return sendErr(http.StatusBadRequest, "MISSING_FIELDS", fmt.Sprintf("to[%d].email is required", i))
		}
	}
	// CC/BCC must also carry a non-empty address: they count toward the recipient
	// cap + abuse metering below, and a blank one would otherwise slip through to
	// a 5xx from Postfix rcpt("") instead of a clean 4xx validation error.
	for i, a := range req.CC {
		if a.Email == "" {
			return sendErr(http.StatusBadRequest, "MISSING_FIELDS", fmt.Sprintf("cc[%d].email is required", i))
		}
	}
	for i, a := range req.BCC {
		if a.Email == "" {
			return sendErr(http.StatusBadRequest, "MISSING_FIELDS", fmt.Sprintf("bcc[%d].email is required", i))
		}
	}
	if req.Subject == "" {
		return sendErr(http.StatusBadRequest, "MISSING_FIELDS", "subject is required")
	}
	if req.TextBody == "" && req.HTMLBody == "" {
		return sendErr(http.StatusBadRequest, "MISSING_FIELDS", "text_body or html_body is required")
	}

	// Cap total recipients per message (To+CC+BCC). Without this, To/CC/BCC were
	// bounded only by the 1 MB JSON body — up to ~1000 recipients delivered from
	// one API call, all counting as a single hit against the abuse limiter
	// (SEND-2). The abuse counters are now metered by recipient (below); this is
	// the hard per-message ceiling, below Postfix's default 1000/msg.
	recipientCount := len(req.To) + len(req.CC) + len(req.BCC)
	if recipientCount > maxRecipientsPerMessage {
		return sendErr(http.StatusBadRequest, "TOO_MANY_RECIPIENTS",
			fmt.Sprintf("a message may address at most %d recipients (got %d); split large sends into multiple messages",
				maxRecipientsPerMessage, recipientCount))
	}

	// Validate sender domain — must be a domain managed by Vectis.
	senderDomain := extractDomain(req.From.Email)
	if senderDomain == "" {
		return sendErr(http.StatusBadRequest, "INVALID_SENDER", "Invalid sender email address")
	}

	domain, err := s.domains.GetByName(ctx, senderDomain)
	if err != nil {
		s.logger.Error("domain lookup failed", "error", err)
		return sendErr(http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to verify sender domain")
	}
	if domain == nil {
		return sendErr(http.StatusForbidden, "DOMAIN_NOT_FOUND",
			"Sender domain '"+senderDomain+"' is not managed by this server")
	}
	if !domain.Active {
		return sendErr(http.StatusForbidden, "DOMAIN_INACTIVE",
			"Sender domain '"+senderDomain+"' is inactive")
	}

	// Authorize the sender domain: API-key scoping first (specific code), then
	// RBAC. These are the two halves of canAccessDomain, split so a scoped-key
	// violation reports API_KEY_DOMAIN_SCOPE rather than a generic FORBIDDEN.
	if !s.apiKeyAllowsDomain(ctx, domain.ID) {
		return sendErr(http.StatusForbidden, "API_KEY_DOMAIN_SCOPE",
			"This API key does not have access to domain '"+senderDomain+"'")
	}
	if !auth.CanAccessAllDomains(adminRole) {
		ok, err := s.adminDomains.HasAccess(ctx, adminID, domain.ID)
		if err != nil {
			// Match canAccessDomain: log the infra failure rather than letting it
			// masquerade as a plain authorization denial. Still fails closed below.
			s.logger.Error("check domain access failed", "error", err, "admin_id", adminID, "domain_id", domain.ID)
		}
		if !ok {
			return sendErr(http.StatusForbidden, "FORBIDDEN",
				"You do not have access to send from domain '"+senderDomain+"'")
		}
	}

	// Abuse detection: check sender mailbox suspension and rate limits.
	senderLocalPart := extractLocalPart(req.From.Email)
	var mailbox *repository.Mailbox
	if senderLocalPart != "" {
		mailbox, _ = s.mailboxes.GetByEmail(ctx, domain.ID, senderLocalPart)
	}
	if mailbox != nil {
		// Check if mailbox is suspended from sending.
		suspended, reason, _ := s.abuseEvents.IsMailboxSuspended(ctx, mailbox.ID)
		if suspended {
			return sendErr(http.StatusForbidden, "MAILBOX_SUSPENDED",
				"Sending suspended for this mailbox: "+reason)
		}
	}

	// IP warmup: count the message's external recipients against today's
	// limit. Over the limit, nothing is accepted and the caller is told when
	// the limit resets. This comes before the abuse rate counters are charged,
	// so a message refused for warmup doesn't use up the sender's hourly
	// capacity (a client retrying could otherwise get its mailbox
	// auto-suspended). The reservation is given back on any path that doesn't
	// end with the message sent. Fails open on a database error, like the
	// abuse checks.
	if on, err := s.warmupActive(ctx); on {
		if err != nil {
			s.logger.Warn("warmup: active check failed, classifying recipients anyway", "error", err)
		}
		externalCount := s.countExternalRecipients(ctx, req.To, req.CC, req.BCC)
		warmup, err := s.warmupManager.Reserve(ctx, externalCount)
		if err != nil {
			s.logger.Error("warmup reserve failed, allowing send", "error", err)
		} else if !warmup.Allowed {
			vectismetrics.WarmupDeferrals.WithLabelValues("api").Inc()
			out := sendErr(http.StatusTooManyRequests, "WARMUP_LIMIT", warmupLimitMessage(warmup, externalCount))
			out.retryAfter = warmup.RetryAfter(time.Now())
			return out
		}
		defer func() {
			if !sent {
				s.warmupManager.Release(ctx, warmup, externalCount)
			}
		}()
	}

	if mailbox != nil {
		// Rate check + spike detection.
		if s.abuseDetector != nil {
			check, err := s.abuseDetector.CheckAndRecordN(ctx, mailbox.ID, domain.ID, recipientCount)
			if err != nil {
				s.logger.Error("abuse check failed", "error", err)
				// Fail open — don't block sending on abuse check errors.
			} else if !check.Allowed {
				// Auto-suspend the mailbox.
				s.abuseEvents.SuspendMailbox(ctx, mailbox.ID, check.Reason)
				action := "suspend"
				s.abuseEvents.LogEvent(ctx, &domain.ID, &mailbox.ID, "auto_suspend", "critical",
					map[string]any{"reason": check.Reason, "hourly_count": check.MailboxCount}, &action)

				vectismetrics.EmailsSendSuspended.Inc()
				return sendErr(http.StatusTooManyRequests, "RATE_LIMIT_EXCEEDED", check.Reason)
			} else if check.SpikeDetected {
				// Log spike alert but allow the send.
				action := "alert"
				s.abuseEvents.LogEvent(ctx, &domain.ID, &mailbox.ID, "rate_spike", "warn",
					map[string]any{"mailbox_hourly": check.MailboxCount, "domain_hourly": check.DomainCount}, &action)
			}
		}
	} else if s.abuseDetector != nil {
		// SEND-1: a From: address on an owned domain with no matching mailbox
		// (e.g. noreply@) has no per-mailbox counter, so it would otherwise skip
		// abuse limiting entirely. Enforce the per-domain hourly cap so this
		// path can't be used for unmetered outbound.
		check, err := s.abuseDetector.CheckAndRecordDomainN(ctx, domain.ID, recipientCount)
		if err != nil {
			s.logger.Error("domain abuse check failed", "error", err, "domain_id", domain.ID)
			// Fail open — mirror the mailbox path; never block on counter errors.
		} else if !check.Allowed {
			action := "alert"
			s.abuseEvents.LogEvent(ctx, &domain.ID, nil, "domain_rate_limit", "warn",
				map[string]any{"domain_hourly": check.DomainCount}, &action)
			return sendErr(http.StatusTooManyRequests, "RATE_LIMIT_EXCEEDED", check.Reason)
		}
	}

	// Validate custom headers — only X-* allowed.
	for k := range req.Headers {
		if !strings.HasPrefix(k, "X-") {
			return sendErr(http.StatusBadRequest, "INVALID_HEADER",
				"Custom headers must start with 'X-': "+k)
		}
	}

	// Check mail sender is initialized.
	if s.mailSender == nil {
		return sendErr(http.StatusServiceUnavailable, "SEND_UNAVAILABLE",
			"Sending is not configured on this server")
	}

	// Build and send.
	msg := &mail.Message{
		From:        req.From,
		To:          req.To,
		CC:          req.CC,
		BCC:         req.BCC,
		ReplyTo:     req.ReplyTo,
		Subject:     req.Subject,
		TextBody:    req.TextBody,
		HTMLBody:    req.HTMLBody,
		Attachments: req.Attachments,
		Headers:     req.Headers,
	}
	s.applyEngagementTracking(msg, req.TrackOpens, req.TrackClicks)

	result, err := s.mailSender.Send(msg)
	if err != nil {
		// Header-injection attempts are client errors, not server faults.
		if errors.Is(err, mail.ErrHeaderInjection) {
			s.logger.Warn("send rejected: header injection", "error", err, "from", req.From.Email)
			return sendErr(http.StatusBadRequest, "INVALID_HEADER",
				"Message rejected: a header field contains illegal characters")
		}
		s.logger.Error("send failed", "error", err, "from", req.From.Email)
		return sendErr(http.StatusInternalServerError, "SEND_FAILED",
			"Failed to send message: "+err.Error())
	}

	sent = true
	vectismetrics.EmailsSent.Inc()
	if v.batch {
		vectismetrics.BatchMessagesSent.Inc()
	}

	// Store message metadata.
	if s.messages != nil {
		var queueID *string
		if result.QueueID != "" {
			queueID = &result.QueueID
		}
		s.messages.Create(ctx, &repository.Message{
			DomainID:   domain.ID,
			MessageID:  result.MessageID,
			Direction:  "outbound",
			Sender:     req.From.Email,
			Recipients: allRecipients(req.To, req.CC, req.BCC),
			Subject:    req.Subject,
			Status:     "sent",
			QueueID:    queueID,
			CreatedAt:  time.Now().UTC(),
		})
	}

	// Increment domain stats.
	if s.mailStats != nil {
		s.mailStats.Increment(ctx, domain.ID, "sent", 0)
	}

	// Audit log.
	s.audit.Log(ctx, &adminID, v.auditAction, "domain", &domain.ID,
		map[string]any{
			"message_id": result.MessageID,
			"from":       req.From.Email,
			"to_count":   len(req.To),
			"subject":    req.Subject,
			"api_key":    apiKeyID != "",
		}, &ip)

	// Fire mail.sent webhook event.
	if s.webhookDispatcher != nil {
		toEmails := make([]string, len(req.To))
		for i, a := range req.To {
			toEmails[i] = a.Email
		}
		data := map[string]any{
			"message_id": result.MessageID,
			"from":       req.From.Email,
			"to":         toEmails,
			"subject":    req.Subject,
			"domain":     senderDomain,
		}
		if v.batch {
			data["batch"] = true
		}
		s.webhookDispatcher.Dispatch(ctx, domain.ID, mail.WebhookEvent{
			ID:        result.MessageID,
			Event:     "mail.sent",
			Timestamp: time.Now().UTC().Format(time.RFC3339),
			Data:      data,
		})
	}

	return sendOK(result.MessageID)
}

// extractDomain returns the domain part of an email address.
func extractDomain(email string) string {
	parts := strings.SplitN(email, "@", 2)
	if len(parts) != 2 || parts[1] == "" {
		return ""
	}
	return strings.ToLower(parts[1])
}

// extractLocalPart returns the local part of an email address.
func extractLocalPart(email string) string {
	parts := strings.SplitN(email, "@", 2)
	if len(parts) != 2 || parts[0] == "" {
		return ""
	}
	return strings.ToLower(parts[0])
}

// warmupActive reports whether sends need warmup accounting at all, so the
// recipient classification below is skipped when no warmup runs.
func (s *Server) warmupActive(ctx context.Context) (bool, error) {
	if s.warmupManager == nil {
		return false, nil
	}
	return s.warmupManager.Active(ctx)
}

// countExternalRecipients counts the recipients whose domain this server
// doesn't host (or hosts but has deactivated). Only those leave the server and
// count toward the sending IP's warmup; local deliveries don't. The domains
// are looked up in one query. A lookup error counts every recipient as
// external, so warmup errs towards limiting.
func (s *Server) countExternalRecipients(ctx context.Context, lists ...[]mail.Address) int {
	var doms []string
	seen := map[string]bool{}
	for _, list := range lists {
		for _, a := range list {
			if d := recipientDomain(a.Email); !seen[d] {
				seen[d] = true
				doms = append(doms, d)
			}
		}
	}
	local, err := s.domains.ActiveNames(ctx, doms)
	if err != nil {
		s.logger.Warn("warmup: recipient domain lookup failed, counting all as external", "error", err)
		local = nil
	}
	n := 0
	for _, list := range lists {
		for _, a := range list {
			if !local[recipientDomain(a.Email)] {
				n++
			}
		}
	}
	return n
}

// recipientDomain is the lower-cased domain of a recipient address: the part
// after the last "@", since a quoted local part may itself contain one
// ("team@east"@example.com).
func recipientDomain(addr string) string {
	addr = strings.TrimSpace(addr)
	if i := strings.LastIndex(addr, "@"); i >= 0 {
		return strings.ToLower(addr[i+1:])
	}
	return ""
}

// warmupLimitMessage explains a WARMUP_LIMIT refusal.
func warmupLimitMessage(d mail.WarmupDecision, external int) string {
	reset := d.ResetAt.UTC().Format("2006-01-02 15:04 UTC")
	if external > d.Limit {
		return fmt.Sprintf("This message has %d external recipients, more than the %d a day allowed on day %d of IP warmup for %s. "+
			"Split it into smaller sends; the limit rises at %s.", external, d.Limit, d.Day, warmupIP(d.IP), reset)
	}
	return fmt.Sprintf("IP warmup daily limit reached for %s: day %d allows %d external recipients and %d have been used. "+
		"Sending resumes at %s.", warmupIP(d.IP), d.Day, d.Limit, d.Sent, reset)
}

// warmupIP strips the prefix length Postgres adds when it prints an inet
// (/32 for IPv4, /128 for IPv6).
func warmupIP(ip string) string {
	if i := strings.IndexByte(ip, '/'); i >= 0 {
		return ip[:i]
	}
	return ip
}
