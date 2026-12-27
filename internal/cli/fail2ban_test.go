package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestParseSSHPorts(t *testing.T) {
	for in, want := range map[string]string{
		"port 54711\naddressfamily any\n": "54711",
		"port 22\nport 54703\n":           "22,54703",
		"":                                "ssh",
		"port none\ngatewayports no\n":    "ssh",
	} {
		if got := parseSSHPorts(in); got != want {
			t.Errorf("parseSSHPorts(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSetupFail2ban(t *testing.T) {
	for _, tc := range []struct {
		name         string
		noMail       error
		mailJailFail bool
		wantMail     bool
		wantErr      string
	}{
		{"both jails", nil, false, true, ""},
		// One jail that can't start stops all of Fail2ban, SSH included.
		{"mail jail fails to start", nil, true, false, "only SSH is protected, not mailbox logins: jail broken"},
		{"no mail log or chain", errors.New("no log"), false, false, "only SSH is protected, not mailbox logins: no log"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			jail := func() string {
				raw, err := os.ReadFile(filepath.Join(root, "etc/fail2ban/jail.d/vectis.conf"))
				if err != nil {
					t.Fatal(err)
				}
				return string(raw)
			}
			running := ""
			restart := func() error {
				if running = ""; tc.mailJailFail && strings.Contains(jail(), "[vectis-mail]") {
					return errors.New("jail broken")
				}
				running = jail()
				return nil
			}
			err := setupFail2ban(root, "54711", "/logs/mail.log", tc.noMail, restart)
			if got := fmt.Sprint(err); (tc.wantErr == "") != (err == nil) || tc.wantErr != "" && got != tc.wantErr {
				t.Errorf("error %q, want %q", got, tc.wantErr)
			}
			if !strings.Contains(running, "[sshd]") || !strings.Contains(running, "port     = 54711\n") {
				t.Errorf("SSH is not protected:\n%s", running)
			}
			if strings.Contains(running, "[vectis-mail]") != tc.wantMail {
				t.Errorf("mail jail present = %v, want %v", !tc.wantMail, tc.wantMail)
			}
		})
	}

	jail := fail2banJail("22", "/logs/mail.log")
	for _, want := range []string{
		"logpath  = /logs/mail.log\n",
		// The jail only bans when each of these is right.
		"backend  = auto\n", "logtimezone = UTC\n", "vectis-docker-user[",
	} {
		if !strings.Contains(jail, want) {
			t.Errorf("jail lacks %q:\n%s", want, jail)
		}
	}
	if strings.Contains(mailPorts, "25") {
		t.Error("a ban must never stop inbound mail")
	}
}

// fail2banMatch applies the filter the way Fail2ban does, to a line whose
// timestamp has been cut off. Go has no lookahead, so that part is done by hand.
func fail2banMatch(t *testing.T, line string) string {
	t.Helper()
	const notOurFault = "(?!Connection lost|Can't connect|Authentication backend error|Temporary)"
	rule := func(key string) string {
		m := regexp.MustCompile(`(?m)^` + key + ` = (.*)$`).FindStringSubmatch(fail2banFilter)
		if m == nil {
			t.Fatalf("filter has no %s", key)
		}
		return m[1]
	}
	fail := rule("failregex")
	if !strings.HasSuffix(fail, notOurFault) {
		t.Fatalf("failregex changed, update this test: %s", fail)
	}
	fail = strings.Replace(strings.TrimSuffix(fail, notOurFault), "<HOST>", `([0-9A-Fa-f.:]+)`, 1)
	if regexp.MustCompile(rule("ignoreregex")).MatchString(line) {
		return ""
	}
	re := regexp.MustCompile(fail)
	m := re.FindStringSubmatchIndex(line)
	if m == nil {
		return ""
	}
	for _, reason := range strings.Split(strings.Trim(notOurFault, "(?!)"), "|") {
		if strings.HasPrefix(line[m[1]:], reason) {
			return ""
		}
	}
	return line[m[2]:m[3]]
}

func TestFail2banFilter(t *testing.T) {
	const warn = " mail postfix/submission/smtpd[91]: warning: "
	for _, tc := range []struct{ line, want string }{
		{warn + "unknown[203.0.113.5]: SASL LOGIN authentication failed: (reason unavailable), sasl_username=a@example.com", "203.0.113.5"},
		{warn + "host.example.net[203.0.113.5]: SASL PLAIN authentication failed: ", "203.0.113.5"},
		{" mail postfix/smtps/smtpd[91]: warning: unknown[203.0.113.5]: SASL PLAIN authentication failed: , sasl_username=a", "203.0.113.5"},
		// Problems on our side.
		{warn + "unknown[203.0.113.5]: SASL LOGIN authentication failed: Connection lost to authentication server", ""},
		{warn + "unknown[203.0.113.5]: SASL LOGIN authentication failed: Temporary authentication failure", ""},
		{warn + "unknown[203.0.113.5]: SASL LOGIN authentication failed: Can't connect to authentication server, sasl_username=(unavailable)", ""},
		{warn + "unknown[203.0.113.5]: SASL LOGIN authentication failed: Authentication backend error, sasl_username=a", ""},
		// Webmail, and Docker's stand-in for every IPv6 client.
		{warn + "localhost[127.0.0.1]: SASL LOGIN authentication failed: x", ""},
		{warn + "unknown[172.18.0.1]: SASL LOGIN authentication failed: x", ""},
		{warn + "unknown[172.31.9.9]: SASL LOGIN authentication failed: x", ""},
		{warn + "unknown[172.32.0.1]: SASL LOGIN authentication failed: x", "172.32.0.1"},
		// Text a client chose must never name somebody else.
		{warn + "unknown[203.0.113.5]: SASL LOGIN authentication failed: x, sasl_username=y[198.51.100.7]: SASL LOGIN authentication failed: z", "203.0.113.5"},
		{warn + "non-SMTP command from unknown[203.0.113.5]: x[198.51.100.7]: SASL LOGIN authentication failed: z", ""},
		{" mail postfix/submission/smtpd[91]: connect from unknown[203.0.113.5]", ""},
	} {
		if got := fail2banMatch(t, tc.line); got != tc.want {
			t.Errorf("matched %q, want %q: %s", got, tc.want, tc.line)
		}
	}
}
