package postfixlog

import (
	"context"
	"log/slog"
	"time"

	"github.com/Veltara-Works/vectis/internal/mail"
	vectismetrics "github.com/Veltara-Works/vectis/internal/metrics"
	"github.com/Veltara-Works/vectis/internal/repository"
)

// MessageLookup is the subset of repository.MessageRepo the emitter needs.
// Defined as an interface so tests can substitute a fake.
type MessageLookup interface {
	GetOutboundByQueueID(ctx context.Context, queueID, messageID string) (*repository.Message, error)
	UpdateStatus(ctx context.Context, id, status string) error
}

// WebhookDispatch is the subset of mail.WebhookDispatcher the emitter needs.
type WebhookDispatch interface {
	Dispatch(ctx context.Context, domainID string, event mail.WebhookEvent)
}

// StatsIncrementer is the subset of repository.MailStatsRepo the emitter needs.
// Nil is tolerated — stats are best-effort.
type StatsIncrementer interface {
	Increment(ctx context.Context, domainID, event string, bytes int) error
}

// NewWebhookEmitter returns a Handler that looks up the message sent through the
// API, updates its status, and fires the corresponding webhook event. Events
// with no resolvable Message-ID or no matching row are dropped: they are about
// other mail, e.g. incoming messages or DSNs generated locally.
func NewWebhookEmitter(
	messages MessageLookup,
	dispatcher WebhookDispatch,
	stats StatsIncrementer,
	logger *slog.Logger,
) Handler {
	if logger == nil {
		logger = slog.Default()
	}
	return func(ctx context.Context, ev Event) {
		if ev.MessageID == "" {
			// Neither seen arriving nor among the messages sent before the
			// start (OpenQueueIDs), so it did not originate from /send.
			return
		}

		// Lookup in DB; use a fresh context so a cancelled tailer ctx
		// doesn't abort the DB call mid-flight.
		dbCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()

		msg, err := messages.GetOutboundByQueueID(dbCtx, ev.QueueID, ev.MessageID)
		if err != nil {
			logger.Error("postfix log emitter: message lookup failed",
				"error", err, "message_id", ev.MessageID, "queue_id", ev.QueueID)
			return
		}
		if msg == nil {
			// Not one of our outbound messages — skip silently.
			return
		}

		var eventName string
		var newStatus string
		switch ev.Type {
		case EventDelivered:
			eventName = "mail.delivered"
			newStatus = "delivered"
			vectismetrics.EmailsDelivered.Inc()
		case EventBounced:
			eventName = "mail.bounced"
			newStatus = "bounced"
			vectismetrics.EmailsBounced.Inc()
		case EventFailed:
			eventName = "mail.failed"
			newStatus = "failed"
		default:
			// Deferred: update status but do not fire a webhook event yet.
			// A deferred message will eventually be delivered, bounce or fail.
			if err := messages.UpdateStatus(dbCtx, msg.ID, "queued"); err != nil {
				logger.Debug("postfix log emitter: deferred status update failed",
					"error", err, "message_id", ev.MessageID)
			}
			return
		}

		if err := messages.UpdateStatus(dbCtx, msg.ID, newStatus); err != nil {
			logger.Error("postfix log emitter: status update failed",
				"error", err, "message_id", ev.MessageID, "new_status", newStatus)
		}

		if stats != nil && ev.Type != EventDelivered {
			_ = stats.Increment(dbCtx, msg.DomainID, newStatus, 0) // "bounced" or "failed"
		}

		dispatcher.Dispatch(dbCtx, msg.DomainID, mail.WebhookEvent{
			ID:        ev.MessageID,
			Event:     eventName,
			Timestamp: ev.Timestamp.Format(time.RFC3339),
			Data: map[string]any{
				"message_id": ev.MessageID,
				"queue_id":   ev.QueueID,
				"recipient":  ev.Recipient,
				"relay":      ev.Relay,
				"dsn":        ev.DSN,
				"delay":      ev.Delay,
				"response":   ev.Response,
				"status":     ev.Status,
			},
		})
	}
}
