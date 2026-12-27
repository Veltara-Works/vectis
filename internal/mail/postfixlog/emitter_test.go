package postfixlog

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/Veltara-Works/vectis/internal/mail"
	"github.com/Veltara-Works/vectis/internal/repository"
)

// recorder stands in for the message store (holding one sent message), the
// webhook dispatcher and the statistics.
type recorder struct {
	msg      repository.Message
	statuses []string
	events   []mail.WebhookEvent
	stats    []string
}

func (r *recorder) GetOutboundByQueueID(_ context.Context, queueID, messageID string) (*repository.Message, error) {
	if queueID != *r.msg.QueueID || messageID != r.msg.MessageID {
		return nil, nil
	}
	return &r.msg, nil
}

func (r *recorder) UpdateStatus(_ context.Context, id, status string) error {
	r.statuses = append(r.statuses, id+" "+status)
	return nil
}

func (r *recorder) Dispatch(_ context.Context, domainID string, ev mail.WebhookEvent) {
	r.events = append(r.events, ev)
}

func (r *recorder) Increment(_ context.Context, domainID, event string, _ int) error {
	r.stats = append(r.stats, domainID+" "+event)
	return nil
}

func TestWebhookEmitter(t *testing.T) {
	for _, c := range []struct {
		name                 string
		ev                   Event
		event, status, stats string // "" = none
	}{
		{"delivered", Event{Type: EventDelivered, Status: "sent"}, "mail.delivered", "delivered", ""},
		{"bounced", Event{Type: EventBounced, Status: "bounced"}, "mail.bounced", "bounced", "bounced"},
		{"given up", Event{Type: EventFailed, Status: "expired"}, "mail.failed", "failed", "failed"},
		{"deferred", Event{Type: EventDeferred, Status: "deferred"}, "", "queued", ""},
		// Another address behind the same alias: only the status may need to change.
		{"repeated", Event{Type: EventBounced, Status: "bounced", Repeated: true}, "", "bounced", ""},
		// Someone else's mail with our Message-ID, e.g. sent back by a mailing list.
		{"same Message-ID in other mail", Event{Type: EventBounced, Status: "bounced", QueueID: "FFFFFF"}, "", "", ""},
		{"unknown Message-ID", Event{Type: EventDelivered, Status: "sent", MessageID: "other@x"}, "", "", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			queueID := "ABCDEF12"
			r := &recorder{msg: repository.Message{ID: "m1", DomainID: "d1", MessageID: "abc@x", QueueID: &queueID}}
			ev := c.ev
			ev.Recipient, ev.Timestamp = "u@example.com", time.Now()
			if ev.QueueID == "" {
				ev.QueueID = queueID
			}
			if ev.MessageID == "" {
				ev.MessageID = "abc@x"
			}
			NewWebhookEmitter(r, r, r, nil)(context.Background(), ev)

			one := func(prefix, s string) []string {
				if s == "" {
					return nil
				}
				return []string{prefix + s}
			}
			if want := one("m1 ", c.status); !slices.Equal(r.statuses, want) {
				t.Errorf("status updates %v, want %v", r.statuses, want)
			}
			if want := one("d1 ", c.stats); !slices.Equal(r.stats, want) {
				t.Errorf("statistics %v, want %v", r.stats, want)
			}
			if c.event == "" {
				if len(r.events) != 0 {
					t.Errorf("unexpected webhook events %+v", r.events)
				}
				return
			}
			if len(r.events) != 1 || r.events[0].Event != c.event || r.events[0].Data["recipient"] != "u@example.com" || r.events[0].Data["status"] != c.ev.Status {
				t.Errorf("webhook events %+v, want one %s", r.events, c.event)
			}
		})
	}
}
