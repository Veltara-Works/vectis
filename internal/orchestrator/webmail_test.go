package orchestrator

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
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
	for out, want := range map[string]bool{
		"\nVECTIS-RESULT {\"found\":true}\n":                      true,
		"[notice] something\n\nVECTIS-RESULT {\"found\":false}\n": false,
	} {
		if got, err := webmailResult(out); err != nil || got != want {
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
		{"", `{"address":"bob@example.com","remove":true}`, http.StatusUnauthorized},
		{"Bearer tok", `{"address":"bob","remove":true}`, http.StatusBadRequest},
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
