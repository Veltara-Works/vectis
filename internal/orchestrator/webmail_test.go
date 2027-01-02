package orchestrator

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

func TestValidWebmailAddress(t *testing.T) {
	for a, want := range map[string]bool{
		"bob@example.com":                 true,
		"--age=1@example.com":             true, // a possible name: it must work, and only as data
		"o'brien+x@example.com":           true,
		"":                                false,
		"bob":                             false,
		"@example.com":                    false,
		"bob@":                            false,
		"bob smith@example.com":           false,
		"bob@example.com\n":               false,
		strings.Repeat("a", 320) + "@b.c": false,
	} {
		if got := validWebmailAddress(a); got != want {
			t.Errorf("%q: got %v, want %v", a, got, want)
		}
	}
}

func TestWebmailResult(t *testing.T) {
	for out, want := range map[string]WebmailAccount{
		"\nVECTIS-RESULT {\"found\":true}\n":                            {Found: true},
		"[notice] something\n\nVECTIS-RESULT {\"found\":false}\n":       {},
		"\nVECTIS-RESULT {\"found\":true,\"data\":{\"accounts\":[]}}\n": {Found: true, Data: json.RawMessage(`{"accounts":[]}`)},
	} {
		if got, err := webmailResult(out); err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%q: got %v %v, want %v", out, got, err, want)
		}
	}
	for _, out := range []string{"", "PHP Fatal error", "VECTIS-RESULT nonsense"} {
		if _, err := webmailResult(out); err == nil {
			t.Errorf("%q: no error", out)
		}
	}
}

// The address must never be part of the command, and php -r wants no opening tag.
func TestWebmailAccountScript(t *testing.T) {
	if !strings.Contains(webmailAccountScript, "stream_get_contents(STDIN)") || strings.Contains(webmailAccountScript, "<?php") ||
		!strings.Contains(webmailAccountScript, webmailResultMark) {
		t.Error("the script doesn't fit the way it is called")
	}
}

func TestWebmailAccountRequestRefused(t *testing.T) {
	s := &Server{token: "tok", logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	h := s.buildRouter()
	for _, tc := range []struct {
		auth, body string
		want       int
	}{
		{"", `{"address":"bob@example.com","action":"remove"}`, http.StatusUnauthorized},
		{"Bearer tok", `{"address":"bob","action":"remove"}`, http.StatusBadRequest},
		{"Bearer tok", `{"address":"bob@example.com","remove":true}`, http.StatusBadRequest},
		{"Bearer tok", `{"address":"bob@example.com","action":"drop"}`, http.StatusBadRequest},
		{"Bearer tok", `nonsense`, http.StatusBadRequest},
	} {
		r := httptest.NewRequest(http.MethodPost, "/internal/webmail/account", strings.NewReader(tc.body))
		if tc.auth != "" {
			r.Header.Set("Authorization", tc.auth)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Errorf("%s: got %d, want %d", tc.body, w.Code, tc.want)
		}
	}
}

// An export can be much larger than the other answers of the orchestrator.
func TestClientWebmailAccountLargeExport(t *testing.T) {
	data := `{"accounts":["` + strings.Repeat("x", 3<<20) + `"]}`
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req WebmailRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Action != WebmailExport {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		io.WriteString(w, `{"data":{"found":true,"data":`+data+`}}`)
	}))
	defer ts.Close()
	acc, err := NewClient(ts.URL, "tok").WebmailAccount(context.Background(), WebmailRequest{Address: "bob@example.com", Action: WebmailExport})
	if err != nil || !acc.Found || string(acc.Data) != data {
		t.Errorf("got found %v, %d bytes, %v", acc.Found, len(acc.Data), err)
	}
}

// During an update the old orchestrator doesn't know the request yet: that is no answer, not "nothing found".
func TestClientWebmailAccountOldOrchestrator(t *testing.T) {
	ts := httptest.NewServer(http.NotFoundHandler())
	defer ts.Close()
	if _, err := NewClient(ts.URL, "tok").WebmailAccount(context.Background(), WebmailRequest{Address: "bob@example.com", Action: WebmailLook}); err == nil {
		t.Error("no error")
	}
}
