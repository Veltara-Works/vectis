package mail

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestValidateSieveName(t *testing.T) {
	valid := []string{
		"roundcube",
		"my filter",
		"vacation-2026",
		"règle", // non-ASCII printable is fine
		"a.b_c-d",
	}
	for _, name := range valid {
		if err := validateSieveName(name); err != nil {
			t.Errorf("validateSieveName(%q) = %v, want nil", name, err)
		}
	}

	invalid := map[string]string{
		"empty":           "",
		"embedded quote":  `evil" \r\nSETACTIVE "x`,
		"backslash":       `foo\bar`,
		"carriage return": "foo\rDELETESCRIPT \"x\"",
		"newline":         "foo\nSETACTIVE \"x\"",
		"null byte":       "foo\x00bar",
		"del control":     "foo\x7fbar",
	}
	for label, name := range invalid {
		if err := validateSieveName(name); err == nil {
			t.Errorf("validateSieveName rejected nothing for %s (%q), want error", label, name)
		}
	}

	// Over-long name is rejected.
	long := make([]byte, 129)
	for i := range long {
		long[i] = 'a'
	}
	if err := validateSieveName(string(long)); err == nil {
		t.Error("validateSieveName accepted a 129-byte name, want error")
	}
}

func TestParseSieveLiteral(t *testing.T) {
	ok := map[string]int{
		"{0}":     0,
		"{1}":     1,
		"{42}":    42,
		"{1234+}": 1234, // non-synchronizing literal marker
		"{0+}":    0,
	}
	for in, want := range ok {
		n, valid := parseSieveLiteral(in)
		if !valid || n != want {
			t.Errorf("parseSieveLiteral(%q) = (%d, %v), want (%d, true)", in, n, valid, want)
		}
	}

	notLiteral := []string{
		"OK",
		"NO script does not exist",
		"",
		"{}",        // no number
		"{-5}",      // negative
		"{12",       // unterminated
		"12}",       // no open brace
		"{1a}",      // non-numeric
		"{ 3 }",     // spaces not allowed
		`{5} "foo"`, // literal must be the whole line
	}
	for _, in := range notLiteral {
		if n, valid := parseSieveLiteral(in); valid {
			t.Errorf("parseSieveLiteral(%q) = (%d, true), want (_, false)", in, n)
		}
	}
}

// Dovecot takes a password only after STARTTLS, and it must never be sent before.
func TestSieveClientSignsInAfterSTARTTLS(t *testing.T) {
	certs := httptest.NewUnstartedServer(nil)
	certs.StartTLS()
	defer certs.Close()

	for name, tc := range map[string]struct {
		answer  string // to STARTTLS
		wantErr string
	}{
		"works":             {"OK \"Begin TLS\"\r\n", ""},
		"no STARTTLS":       {"NO \"not available\"\r\n", "STARTTLS failed"},
		"data slipped in":   {"OK\r\nOK \"Logged in\"\r\n", "STARTTLS failed"},
		"connection closed": {"", "STARTTLS failed"},
	} {
		t.Run(name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			early := make(chan string, 1) // what came without TLS after STARTTLS
			go func() {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				defer conn.Close()
				r := bufio.NewReader(conn)
				fmt.Fprint(conn, "\"SASL\" \"\"\r\n\"STARTTLS\"\r\nOK \"ready\"\r\n")
				if l, _ := r.ReadString('\n'); l != "STARTTLS\r\n" {
					early <- l
					return
				}
				fmt.Fprint(conn, tc.answer)
				if tc.wantErr != "" {
					if tc.answer == "" {
						early <- ""
						return
					}
					rest, _ := io.ReadAll(r)
					early <- string(rest)
					return
				}
				early <- ""
				s := tls.Server(conn, &tls.Config{Certificates: certs.TLS.Certificates})
				sr := bufio.NewReader(s)
				fmt.Fprint(s, "\"SASL\" \"PLAIN\"\r\nOK \"TLS\"\r\n")
				if l, _ := sr.ReadString('\n'); l != "AUTHENTICATE \"PLAIN\" \""+encodeBase64([]byte("\x00bob\x00pw"))+"\"\r\n" {
					fmt.Fprint(s, "NO\r\n")
					return
				}
				fmt.Fprint(s, "OK\r\n")
				_, _ = sr.ReadString('\n')
				fmt.Fprint(s, "\"mine\" ACTIVE\r\nOK\r\n")
			}()
			host, port, _ := net.SplitHostPort(ln.Addr().String())
			scripts, err := NewSieveClient(host, port, slog.New(slog.DiscardHandler)).ListScripts("bob", "pw")
			if got := <-early; got != "" {
				t.Errorf("sent without TLS: %q", got)
			}
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("got error %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil || len(scripts) != 1 || scripts[0] != (SieveScript{Name: "mine", Active: true}) {
				t.Errorf("got %v, %v", scripts, err)
			}
		})
	}
}
