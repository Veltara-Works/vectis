package cli

import (
	"bytes"
	"os"
	"path/filepath"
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
	root := t.TempDir()
	var warn bytes.Buffer
	restarts := 0
	restart := func() error { restarts++; return nil }
	read := func() string {
		raw, err := os.ReadFile(filepath.Join(root, "etc/fail2ban/jail.d/vectis.conf"))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}

	// No mail log yet: a jail for it would stop Fail2ban starting at all.
	if err := setupFail2ban(root, "ssh", "", restart, &warn); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(read(), "[vectis-mail]") || !strings.Contains(warn.String(), "only SSH is protected") {
		t.Errorf("without a log: jail %q, warning %q", read(), warn.String())
	}

	warn.Reset()
	if err := setupFail2ban(root, "54711", "/logs/mail.log", restart, &warn); err != nil {
		t.Fatal(err)
	}
	jail := read()
	for _, want := range []string{
		"port     = 54711\n", "logpath  = /logs/mail.log\n",
		// The jail only bans when each of these is right.
		"backend  = auto\n", "logtimezone = UTC\n", "vectis-docker-user[",
	} {
		if !strings.Contains(jail, want) {
			t.Errorf("jail lacks %q:\n%s", want, jail)
		}
	}
	if strings.Contains(jail, "25,") || strings.Contains(jail, "postfix-sasl") || warn.Len() > 0 || restarts != 2 {
		t.Errorf("warn %q, restarts %d, jail:\n%s", warn.String(), restarts, jail)
	}
}
