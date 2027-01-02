package mail

import (
	"bufio"
	"crypto/tls"
	"errors"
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

// startSieve is a ManageSieve server for one session: it answers each command after the sign-in in turn.
func startSieve(t *testing.T, answers ...string) (*SieveClient, <-chan []string) {
	t.Helper()
	certs := httptest.NewUnstartedServer(nil)
	certs.StartTLS()
	t.Cleanup(certs.Close)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	got := make(chan []string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		fmt.Fprint(conn, "OK\r\n")
		_, _ = bufio.NewReader(conn).ReadString('\n')
		fmt.Fprint(conn, "OK\r\n")
		s := tls.Server(conn, &tls.Config{Certificates: certs.TLS.Certificates})
		r := bufio.NewReader(s)
		fmt.Fprint(s, "OK\r\n")
		_, _ = r.ReadString('\n')
		fmt.Fprint(s, "OK\r\n")
		var commands []string
		for _, a := range answers {
			l, _ := r.ReadString('\n')
			commands = append(commands, strings.TrimSpace(l))
			fmt.Fprint(s, a)
		}
		got <- commands
		_, _ = io.Copy(io.Discard, r)
	}()
	host, port, _ := net.SplitHostPort(ln.Addr().String())
	return NewSieveClient(host, port, slog.New(slog.DiscardHandler)), got
}

func TestPutScriptGivesTheReason(t *testing.T) {
	for answer, want := range map[string]string{
		"NO {27}\r\nline 1: unknown\r\ncommand x\r\n":     "line 1: unknown\ncommand x",
		"NO (QUOTA/MAXSIZE) {8}\r\ntoo long\r\n":          "too long",
		"NO (QUOTA/MAXSCRIPTS) \"Too many scripts.\"\r\n": "Too many scripts.",
		"NO \"unknown command \\\"foo\\\"\"\r\n":          `unknown command "foo"`,
	} {
		c, _ := startSieve(t, answer)
		err := c.PutScript("bob", "pw", "x", "keep;")
		var refused *SieveRefusedError
		if !errors.As(err, &refused) || refused.Reason != want {
			t.Errorf("%q: got %v, want %q", answer, err, want)
		}
	}
}

func TestDeleteScriptInUse(t *testing.T) {
	c, got := startSieve(t, "NO (ACTIVE) \"You may not delete an active script.\"\r\n", "OK\r\n", "OK\r\n")
	if err := c.DeleteScript("bob", "pw", "x"); err != nil {
		t.Fatal(err)
	}
	if cmds := strings.Join(<-got, "|"); cmds != `DELETESCRIPT "x"|SETACTIVE ""|DELETESCRIPT "x"` {
		t.Errorf("commands: %s", cmds)
	}
	// Any other refusal leaves the script in use alone.
	c, got = startSieve(t, "NO (NONEXISTENT) \"Script does not exist.\"\r\n")
	if err := c.DeleteScript("bob", "pw", "x"); err == nil {
		t.Error("no error for a script that does not exist")
	}
	if cmds := <-got; len(cmds) != 1 {
		t.Errorf("commands: %v", cmds)
	}
}
