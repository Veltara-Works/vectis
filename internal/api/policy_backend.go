package api

import (
	"context"
	"os"
	"strconv"
	"strings"

	vectismetrics "github.com/Veltara-Works/vectis/internal/metrics"
	"github.com/Veltara-Works/vectis/internal/policy"
)

// policyBackend adapts the API server's repositories and abuse detector to the
// policy.Backend interface, so the Postfix submission policy server enforces the
// same per-mailbox send-suspend + rate-limit controls as the HTTP send path
// (handle_send.go). See internal/policy and vectis-private issue #5.
type policyBackend struct {
	s *Server
}

// ResolveLogin maps a SASL login (full email) to its mailbox + domain IDs,
// mirroring how the send handler resolves a sender. A login for a domain or
// mailbox this server doesn't manage returns found=false (no error), so the
// policy server lets it pass rather than tempfailing.
func (b policyBackend) ResolveLogin(ctx context.Context, login string) (mailboxID, domainID string, found bool, err error) {
	local := extractLocalPart(login)
	dom := extractDomain(login)
	if local == "" || dom == "" {
		return "", "", false, nil
	}
	domain, err := b.s.domains.GetByName(ctx, dom)
	if err != nil {
		return "", "", false, err
	}
	if domain == nil {
		return "", "", false, nil
	}
	mailbox, err := b.s.mailboxes.GetByEmail(ctx, domain.ID, local)
	if err != nil {
		return "", "", false, err
	}
	if mailbox == nil {
		return "", "", false, nil
	}
	return mailbox.ID, domain.ID, true, nil
}

func (b policyBackend) IsMailboxSuspended(ctx context.Context, mailboxID string) (bool, string, error) {
	return b.s.abuseEvents.IsMailboxSuspended(ctx, mailboxID)
}

func (b policyBackend) CheckAndRecord(ctx context.Context, mailboxID, domainID string, recipients int) (bool, string, int64, error) {
	if b.s.abuseDetector == nil {
		return true, "", 0, nil
	}
	res, err := b.s.abuseDetector.CheckAndRecordN(ctx, mailboxID, domainID, recipients)
	if err != nil {
		return true, "", 0, err
	}
	return res.Allowed, res.Reason, res.MailboxCount, nil
}

// AutoSuspend mirrors the auto-suspend branch of handle_send: flip
// send_suspended, log a critical abuse event, bump the metric. Best-effort.
func (b policyBackend) AutoSuspend(ctx context.Context, mailboxID, domainID, reason string, hourly int64) {
	if err := b.s.abuseEvents.SuspendMailbox(ctx, mailboxID, reason); err != nil {
		b.s.logger.Error("policy: auto-suspend failed", "mailbox_id", mailboxID, "error", err)
		return
	}
	action := "suspend"
	b.s.abuseEvents.LogEvent(ctx, &domainID, &mailboxID, "auto_suspend", "critical",
		map[string]any{"reason": reason, "hourly_count": hourly, "path": "submission"}, &action)
	vectismetrics.EmailsSendSuspended.Inc()
}

// SenderAllowed reports whether login may send as sender: its own address, an
// active alias that delivers to it, or, for an address nothing else claims, the
// domain's catch-all when that delivers to it.
func (b policyBackend) SenderAllowed(ctx context.Context, login, sender string) (bool, error) {
	login, sender = strings.ToLower(login), strings.ToLower(sender)
	if login == sender {
		return true, nil
	}
	local, dom := extractLocalPart(sender), extractDomain(sender)
	if local == "" || dom == "" {
		return false, nil
	}
	domain, err := b.s.domains.GetByName(ctx, dom)
	if err != nil || domain == nil || !domain.Active {
		return false, err
	}
	alias, err := b.s.aliases.GetBySource(ctx, domain.ID, local)
	if err != nil {
		return false, err
	}
	if alias != nil && alias.Active {
		return deliversTo(alias.Destination, login), nil
	}
	mailbox, err := b.s.mailboxes.GetByEmail(ctx, domain.ID, local)
	if err != nil || mailbox != nil {
		return false, err // someone else's mailbox
	}
	catchAll, err := b.s.aliases.GetBySource(ctx, domain.ID, "")
	if err != nil || catchAll == nil || !catchAll.Active {
		return false, err
	}
	return deliversTo(catchAll.Destination, login), nil
}

// deliversTo reports whether an alias destination list includes address.
func deliversTo(destinations, address string) bool {
	for _, d := range strings.Split(destinations, ",") {
		if strings.EqualFold(strings.TrimSpace(d), address) {
			return true
		}
	}
	return false
}

// SenderMismatch records a login sending as an address it doesn't own as an
// abuse event. Best-effort.
func (b policyBackend) SenderMismatch(ctx context.Context, mailboxID, domainID, login, sender string, refused bool) {
	severity, action := "info", "none"
	if refused {
		severity, action = "warn", "reject"
	}
	if _, err := b.s.abuseEvents.LogEvent(ctx, &domainID, &mailboxID, "sender_mismatch", severity,
		map[string]any{"login": login, "sender": sender, "refused": refused, "path": "submission"}, &action); err != nil {
		b.s.logger.Error("policy: record sender mismatch failed", "mailbox_id", mailboxID, "error", err)
	}
}

// StartPolicyServer starts the Postfix submission access-policy server. It
// listens on an internal TCP port (default :10099) that the submission/smtps
// services reach via check_policy_service; Postfix shares the vectis-data
// network with the api container and resolves it as vectis-api.
//
// Configuration via env (all optional):
//   - VECTIS_POLICY_LISTEN   listen address, default ":10099"; "off"/"disabled" disables
//   - VECTIS_POLICY_RATELIMIT "false" to enforce only the explicit suspend flag (no rate-limit)
//   - VECTIS_POLICY_FAILOPEN  "false" to tempfail (451) on backend errors instead of failing open
func (s *Server) StartPolicyServer() {
	addr := os.Getenv("VECTIS_POLICY_LISTEN")
	if addr == "" {
		addr = ":10099"
	}
	if strings.EqualFold(addr, "off") || strings.EqualFold(addr, "disabled") {
		s.logger.Info("submission policy server disabled via VECTIS_POLICY_LISTEN")
		return
	}

	cfg := policy.Config{
		ListenAddr: addr,
		Hostname:   s.hostname,
		RateLimit:  os.Getenv("VECTIS_POLICY_RATELIMIT") != "false",
		FailOpen:   os.Getenv("VECTIS_POLICY_FAILOPEN") != "false",
		OnReject: func(reason string) {
			vectismetrics.SubmissionPolicyRejects.WithLabelValues(reason).Inc()
			if reason == "warmup_limit" {
				vectismetrics.WarmupDeferrals.WithLabelValues("submission").Inc()
			}
		},
		SenderCheck: policy.SenderCheckReport,
		OnSenderMismatch: func(refused bool) {
			vectismetrics.SubmissionSenderMismatches.WithLabelValues(strconv.FormatBool(refused)).Inc()
		},
	}
	if s.cfg != nil {
		mode, ok := s.cfg.Postfix.SenderCheckMode()
		if !ok {
			s.logger.Error("unknown postfix.sender_check, using report", "value", s.cfg.Postfix.SenderCheck)
		}
		cfg.SenderCheck = mode
	}
	if s.abuseDetector != nil {
		cfg.MaxRecipients = s.abuseDetector.MailboxLimit()
	}
	if s.warmupManager != nil {
		cfg.Warmup = policyWarmup{s: s}
	}
	s.policyServer = policy.New(policyBackend{s: s}, cfg, s.logger.With("component", "submission-policy"))

	if err := s.policyServer.Start(); err != nil {
		s.logger.Error("failed to start submission policy server", "error", err)
	}
}

// StopPolicyServer drains the policy server on shutdown.
func (s *Server) StopPolicyServer() {
	if s.policyServer != nil {
		s.policyServer.Stop()
	}
}

// policyWarmup adapts the warmup manager to policy.Warmup, so authenticated
// SMTP submission is held to the same IP warmup daily limit as the HTTP send
// API (handle_send.go).
type policyWarmup struct {
	s *Server
}

// Active reports whether a warmup is running. A lookup error reports true,
// so recipients are classified and the reservation fails open.
func (w policyWarmup) Active(ctx context.Context) bool {
	on, _ := w.s.warmupManager.Active(ctx)
	return on
}

// IsLocalDomain reports whether the domain is hosted (and active) here, the
// same test the send API uses to count external recipients.
func (w policyWarmup) IsLocalDomain(ctx context.Context, domain string) (bool, error) {
	d, err := w.s.domains.GetByName(ctx, domain)
	if err != nil {
		return false, err
	}
	return d != nil && d.Active, nil
}

func (w policyWarmup) ReserveWarmup(ctx context.Context, n int) (bool, string, func(), error) {
	d, err := w.s.warmupManager.Reserve(ctx, n)
	if err != nil || d.Allowed {
		release := func() { w.s.warmupManager.Release(ctx, d, n) }
		return true, "", release, err
	}
	return false, warmupLimitMessage(d, n), nil, nil
}
