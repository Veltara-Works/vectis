package policy

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestSenderCheck(t *testing.T) {
	const login = "bob@example.com"
	cases := []struct {
		name, mode, sender string
		allowed            bool
		err                error
		wantRefused        bool
		wantRecorded       int
	}{
		{"own address", SenderCheckEnforce, "Bob@Example.com", false, nil, false, 0},
		{"null sender", SenderCheckEnforce, "", false, nil, false, 0},
		{"alias", SenderCheckEnforce, "sales@example.com", true, nil, false, 0},
		{"report sends anyway", SenderCheckReport, "ceo@example.com", false, nil, false, 1},
		{"enforce refuses", SenderCheckEnforce, "ceo@example.com", false, nil, true, 1},
		{"lookup error allows", SenderCheckEnforce, "ceo@example.com", false, errors.New("db down"), false, 0},
		{"off", SenderCheckOff, "ceo@example.com", false, nil, false, 0},
		{"unset is off", "", "ceo@example.com", false, nil, false, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := &fakeBackend{resolveID: "m1", resolveDom: "d1", resolveFound: true, rateAllowed: true,
				senderAllowed: tc.allowed, senderErr: tc.err}
			rejected := ""
			s := testServer(b, Config{RateLimit: true, SenderCheck: tc.mode, OnReject: func(r string) { rejected = r }})
			// The realm Postfix may append must not turn an own address into a mismatch.
			got := s.evaluate(context.Background(), map[string]string{"protocol_state": "DATA",
				"sasl_username": login + "@mail.example.com", "sender": tc.sender})
			if refused := strings.HasPrefix(got, "554 5.7.1"); refused != tc.wantRefused || (rejected == "sender_mismatch") != tc.wantRefused {
				t.Errorf("action %q, reject label %q", got, rejected)
			}
			if b.mismatches != tc.wantRecorded {
				t.Errorf("recorded %d, want %d", b.mismatches, tc.wantRecorded)
			}
			// A refused message isn't charged to the mailbox's rate.
			if tc.wantRefused == (b.rateCalls > 0) {
				t.Errorf("rate calls = %d", b.rateCalls)
			}
		})
	}
}

// A login with no mailbox (a mailbox-less API sender) has nothing to compare.
func TestSenderCheckSkipsUnknownLogin(t *testing.T) {
	b := &fakeBackend{}
	s := testServer(b, Config{SenderCheck: SenderCheckEnforce})
	got := s.evaluate(context.Background(), map[string]string{"protocol_state": "DATA",
		"sasl_username": "app@example.com", "sender": "ceo@example.com"})
	if strings.HasPrefix(got, "554") || b.mismatches != 0 {
		t.Errorf("action %q, recorded %d", got, b.mismatches)
	}
}

func TestSenderMismatchRecordedOncePerDay(t *testing.T) {
	b := &fakeBackend{resolveID: "m1", resolveFound: true}
	counted := 0
	s := testServer(b, Config{SenderCheck: SenderCheckReport, OnSenderMismatch: func(bool) { counted++ }})
	now := time.Now()
	s.now = func() time.Time { return now }
	send := func(sender string) {
		s.evaluate(context.Background(), map[string]string{"sasl_username": "bob@example.com", "sender": sender})
	}
	send("ceo@example.com")
	send("ceo@example.com")
	send("cfo@example.com")
	if b.mismatches != 2 || counted != 3 {
		t.Fatalf("recorded %d (want 2), counted %d (want 3)", b.mismatches, counted)
	}
	now = now.Add(mismatchTTL)
	send("ceo@example.com")
	if b.mismatches != 3 {
		t.Errorf("not recorded again after a day: %d", b.mismatches)
	}

	// A login cycling through senders can't grow the table without limit.
	for i := range maxMismatches + 10 {
		s.firstMismatch(fmt.Sprint(i))
	}
	if len(s.mismatches) > maxMismatches {
		t.Errorf("table grew to %d", len(s.mismatches))
	}
}
