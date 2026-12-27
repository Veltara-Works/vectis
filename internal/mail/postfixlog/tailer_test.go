package postfixlog

import (
	"context"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// newTestTailer builds a Tailer without starting the goroutines, suitable
// for unit testing processLine directly.
func newTestTailer(handler Handler) *Tailer {
	return &Tailer{
		handler:  handler,
		queueMap: make(map[string]queueEntry),
		cap:      100,
		ttl:      time.Hour,
		stopCh:   make(chan struct{}),
		doneCh:   make(chan struct{}),
	}
}

func TestProcessLine_CleanupRecordsMessageID(t *testing.T) {
	tr := newTestTailer(func(ctx context.Context, ev Event) {
		t.Fatalf("cleanup should not emit an event, got %+v", ev)
	})

	tr.processLine(`Apr 18 12:00:00 host postfix/cleanup[1234]: ABCDEF12: message-id=<abc@mail.example.com>`)

	if got := tr.lookupQueueID("ABCDEF12"); got != "abc@mail.example.com" {
		t.Fatalf("expected message-id recorded, got %q", got)
	}
}

func TestProcessLine_DeliveredEmitsEvent(t *testing.T) {
	var got Event
	var gotMu sync.Mutex
	tr := newTestTailer(func(ctx context.Context, ev Event) {
		gotMu.Lock()
		got = ev
		gotMu.Unlock()
	})

	tr.Remember("ABCDEF12", "abc@mail.example.com")
	tr.processLine(`Apr 18 12:00:01 host postfix/smtp[5678]: ABCDEF12: to=<user@example.com>, relay=mx.example.com[1.2.3.4]:25, delay=0.5, delays=0.1/0/0.2/0.2, dsn=2.0.0, status=sent (250 2.0.0 Ok: queued as 123456)`)

	if got.Type != EventDelivered {
		t.Fatalf("expected delivered, got %s", got.Type)
	}
	if got.MessageID != "abc@mail.example.com" {
		t.Fatalf("expected message_id resolved, got %q", got.MessageID)
	}
	if got.Recipient != "user@example.com" {
		t.Fatalf("expected recipient extracted, got %q", got.Recipient)
	}
	if got.Relay != "mx.example.com[1.2.3.4]:25" {
		t.Fatalf("expected relay extracted, got %q", got.Relay)
	}
	if got.DSN != "2.0.0" {
		t.Fatalf("expected dsn=2.0.0, got %q", got.DSN)
	}
	if got.Delay != 0.5 {
		t.Fatalf("expected delay=0.5, got %v", got.Delay)
	}
	if got.Response != "250 2.0.0 Ok: queued as 123456" {
		t.Fatalf("expected full SMTP response, got %q", got.Response)
	}
}

func TestProcessLine_BouncedEmitsEvent(t *testing.T) {
	var got Event
	tr := newTestTailer(func(ctx context.Context, ev Event) { got = ev })

	tr.Remember("ABCDEF12", "abc@mail.example.com")
	tr.processLine(`Apr 18 12:00:01 host postfix/smtp[5678]: ABCDEF12: to=<user@example.com>, relay=mx.example.com[1.2.3.4]:25, delay=1.0, delays=0.1/0/0.2/0.7, dsn=5.1.1, status=bounced (host mx.example.com said: 550 5.1.1 <user@example.com>: User unknown in virtual mailbox table (in reply to RCPT TO command))`)

	if got.Type != EventBounced {
		t.Fatalf("expected bounced, got %s", got.Type)
	}
	if got.DSN != "5.1.1" {
		t.Fatalf("expected dsn=5.1.1, got %q", got.DSN)
	}
	if got.MessageID != "abc@mail.example.com" {
		t.Fatalf("expected message_id resolved, got %q", got.MessageID)
	}
}

func TestProcessLine_DeferredEmitsEvent(t *testing.T) {
	var got Event
	tr := newTestTailer(func(ctx context.Context, ev Event) { got = ev })

	tr.Remember("DEADBEEF", "xyz@mail.example.com")
	tr.processLine(`postfix/smtp[1]: DEADBEEF: to=<x@y.com>, relay=none, delay=300, delays=0/0/300/0, dsn=4.4.1, status=deferred (connect to y.com[1.1.1.1]:25: Connection timed out)`)

	if got.Type != EventDeferred {
		t.Fatalf("expected deferred, got %s", got.Type)
	}
}

func TestProcessLine_LMTPEmitsEvent(t *testing.T) {
	// LMTP deliveries (Postfix → local Dovecot) now fire mail.delivered
	// just like external SMTP. From the sender's perspective, mail reached
	// its destination mailserver — whether that server is ours or external
	// is an implementation detail. The complementary mail.received event
	// is fired by the inbound pipeline for the recipient's domain owner.
	var got Event
	tr := newTestTailer(func(ctx context.Context, ev Event) { got = ev })
	tr.Remember("ABCDEF12", "abc@mail.example.com")
	tr.processLine(`postfix/lmtp[5678]: ABCDEF12: to=<mail@local.example.com>, relay=dovecot[172.19.0.4]:24, delay=0.1, dsn=2.0.0, status=sent (250 2.0.0 <mail@local.example.com> Sfkz... Saved)`)

	if got.Type != EventDelivered {
		t.Fatalf("expected delivered, got %s", got.Type)
	}
	if got.MessageID != "abc@mail.example.com" {
		t.Fatalf("expected message_id resolved, got %q", got.MessageID)
	}
	if got.Relay != "dovecot[172.19.0.4]:24" {
		t.Fatalf("expected local dovecot relay, got %q", got.Relay)
	}
}

func TestProcessLine_NoQueueIDMapping(t *testing.T) {
	// When no cleanup line preceded the delivery (e.g. tailer started mid-run),
	// we still emit the event but with an empty MessageID. The server-side
	// resolver can then skip dispatch.
	var got Event
	tr := newTestTailer(func(ctx context.Context, ev Event) { got = ev })

	tr.processLine(`postfix/smtp[1]: FEEDFACE: to=<u@e.com>, relay=mx.e.com[1.2.3.4]:25, delay=1, dsn=2.0.0, status=sent (250 OK)`)

	if got.Type != EventDelivered {
		t.Fatalf("expected delivered, got %s", got.Type)
	}
	if got.MessageID != "" {
		t.Fatalf("expected empty message_id, got %q", got.MessageID)
	}
	if got.QueueID != "FEEDFACE" {
		t.Fatalf("expected queue_id preserved, got %q", got.QueueID)
	}
}

func TestProcessLine_NonMailLinesIgnored(t *testing.T) {
	tr := newTestTailer(func(ctx context.Context, ev Event) {
		t.Fatalf("non-delivery lines must not emit events, got %+v", ev)
	})
	tr.processLine(`postfix/master[1]: daemon started -- version 3.9.1, configuration /etc/postfix`)
	tr.processLine(`postfix/qmgr[2]: ABCDEF12: from=<s@e.com>, size=1234, nrcpt=1 (queue active)`)
	tr.processLine(`some completely unrelated line that is not postfix at all`)
}

func TestQueueMapEviction(t *testing.T) {
	tr := newTestTailer(nil)
	tr.cap = 3

	tr.Remember("A", "a@x")
	time.Sleep(2 * time.Millisecond)
	tr.Remember("B", "b@x")
	time.Sleep(2 * time.Millisecond)
	tr.Remember("C", "c@x")
	// Now at cap. Adding D should evict the oldest (A).
	time.Sleep(2 * time.Millisecond)
	tr.Remember("D", "d@x")

	if tr.lookupQueueID("A") != "" {
		t.Fatalf("expected A to be evicted")
	}
	if tr.lookupQueueID("D") != "d@x" {
		t.Fatalf("expected D to be present")
	}
}

// Log lines from Postfix 3.11.8, with maximal_queue_lifetime shortened. One
// recipient gets the message, one only at the second attempt, and two never do.
func TestProcessLine_GivesUp(t *testing.T) {
	for _, status := range []string{"expired", "force-expired"} { // force-expired: postsuper -e
		t.Run(status, func(t *testing.T) {
			var got []Event
			tr := newTestTailer(func(_ context.Context, ev Event) { got = append(got, ev) })
			for _, l := range []string{
				`Dec 27 05:12:03 mail postfix/cleanup[94]: 434BE1015DD: message-id=<abc@mail.example.com>`,
				`Dec 27 05:12:03 mail postfix/qmgr[83]: 434BE1015DD: from=<app@example.com>, size=258, nrcpt=4 (queue active)`,
				`Dec 27 05:12:03 mail postfix/smtp[95]: 434BE1015DD: to=<a@ok.test>, relay=mx.ok.test[192.0.2.9]:25, delay=1, delays=1/0.01/0/0, dsn=2.0.0, status=sent (250 2.0.0 Ok)`,
				`Dec 27 05:12:03 mail postfix/smtp[95]: 434BE1015DD: to=<late@ok.test>, relay=mx.ok.test[192.0.2.9]:25, delay=1, delays=1/0.01/0/0, dsn=4.7.1, status=deferred (host mx.ok.test[192.0.2.9] said: 450 4.7.1 Greylisted (in reply to RCPT TO command))`,
				`Dec 27 05:12:03 mail postfix/smtp[95]: 434BE1015DD: to=<b@down.test>, relay=none, delay=0.81, delays=0.81/0/0/0, tls=none?, dsn=4.4.1, status=deferred (connect to down.test[192.0.2.1]:25: Network unreachable)`,
				`Dec 27 05:12:03 mail postfix/smtp[95]: 434BE1015DD: to=<c@down2.test>, orig_to=<info@example.com>, relay=none, delay=0.82, delays=0.81/0/0/0, tls=none?, dsn=4.4.1, status=deferred (connect to down2.test[192.0.2.2]:25: Network unreachable)`,
				`Dec 27 05:12:29 mail postfix/smtp[95]: 434BE1015DD: to=<late@ok.test>, relay=mx.ok.test[192.0.2.9]:25, delay=26, delays=26/0/0/0, dsn=2.0.0, status=sent (250 2.0.0 Ok)`,
				`Dec 27 05:12:29 mail postfix/error[149]: 434BE1015DD: to=<b@down.test>, relay=none, delay=27, delays=27/0.01/0/0, dsn=4.4.1, status=deferred (delivery temporarily suspended: connect to down.test[192.0.2.1]:25: Network unreachable)`,
			} {
				tr.processLine(l)
			}

			got = nil
			tr.processLine(`Dec 27 05:12:30 mail postfix/qmgr[83]: 434BE1015DD: from=<app@example.com>, status=` + status + `, returned to sender`)
			tr.processLine(`Dec 27 05:12:30 mail postfix/bounce[141]: 434BE1015DD: sender non-delivery notification: D73DC1015CF`)
			tr.processLine(`Dec 27 05:12:30 mail postfix/qmgr[83]: 434BE1015DD: removed`)

			slices.SortFunc(got, func(a, b Event) int { return strings.Compare(a.Recipient, b.Recipient) })
			want := []Event{
				{Recipient: "b@down.test", Delay: 27, Response: "delivery temporarily suspended: connect to down.test[192.0.2.1]:25: Network unreachable"},
				{Recipient: "info@example.com", Delay: 0.82, Response: "connect to down2.test[192.0.2.2]:25: Network unreachable"},
			}
			if len(got) != len(want) {
				t.Fatalf("got %d events, want %d: %+v", len(got), len(want), got)
			}
			for i, w := range want {
				w.Type, w.Status, w.DSN, w.Relay = EventFailed, "expired", "4.4.1", "none"
				w.QueueID, w.MessageID, w.Timestamp = "434BE1015DD", "abc@mail.example.com", got[i].Timestamp
				if got[i] != w {
					t.Errorf("event %d:\n got %+v\nwant %+v", i, got[i], w)
				}
			}
		})
	}
}

func TestProcessLine_RecipientIsTheAddressTheSenderUsed(t *testing.T) {
	var got Event
	tr := newTestTailer(func(_ context.Context, ev Event) { got = ev })
	tr.processLine(`postfix/lmtp[5678]: ABCDEF12: to=<alice@example.com>, orig_to=<info@example.com>, relay=dovecot[172.19.0.4]:24, delay=0.1, dsn=2.0.0, status=sent (250 2.0.0 <alice@example.com> Saved)`)
	if got.Recipient != "info@example.com" {
		t.Errorf("recipient = %q, want the alias the message was sent to", got.Recipient)
	}
}

// Postfix also hands a copy of each inbound message to the notification script.
func TestProcessLine_InternalCopyIsNoDelivery(t *testing.T) {
	tr := newTestTailer(func(_ context.Context, ev Event) { t.Errorf("unexpected event %+v", ev) })
	tr.processLine(`postfix/pipe[77]: ABCDEF12: to=<alice=example.com@vectis.notify>, relay=vectis_notify, delay=0.2, delays=0.1/0.01/0/0.1, dsn=2.0.0, status=sent (delivered via vectis_notify service)`)
}

// The cap must only matter for mail that is in the queue, so that a message
// waiting for days isn't pushed out by those that were delivered in the meantime.
func TestProcessLine_ForgetsMailThatLeftTheQueue(t *testing.T) {
	tr := newTestTailer(nil)
	tr.cap = 2
	tr.Remember("AAAAAA", "waiting@x")
	for _, id := range []string{"BBBBBB", "CCCCCC", "DDDDDD"} {
		tr.processLine(`postfix/cleanup[1]: ` + id + `: message-id=<` + id + `@x>`)
		tr.processLine(`postfix/qmgr[2]: ` + id + `: removed`)
	}
	if got := tr.lookupQueueID("AAAAAA"); got != "waiting@x" {
		t.Errorf("message still in the queue was forgotten, got %q", got)
	}
}
