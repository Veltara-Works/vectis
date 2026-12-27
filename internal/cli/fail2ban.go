package cli

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

// mailPorts are the ports a banned address loses: every one that takes a
// mailbox password. Port 25 is left out, so a ban never stops inbound mail.
const mailPorts = "465,587,993,995,4190"

// defaultMailLog is where Docker keeps the postfix-logs volume.
const defaultMailLog = "/var/lib/docker/volumes/vectis_postfix-logs/_data/mail.log"

// fail2banFilter matches a refused SMTP login in the Postfix log. It is anchored
// at the start of the line, before anything the client can choose. Failures on
// our side ("Connection lost to authentication server" and so on) don't count,
// except when Dovecot is up and its database isn't: Postfix logs that exactly
// like a wrong password. Loopback and Docker addresses are never
// matched: webmail signs in from one, and Docker presents every IPv6 client as
// one, so a ban would hit everybody behind it.
const fail2banFilter = `# Vectis Mail Server: refused SMTP logins (written by "vectis fail2ban setup")
[Definition]
failregex = ^\s*\S+ postfix/(?:submission/|smtps/)?smtpd\[\d+\]: warning: [^\[]*\[<HOST>\]: SASL \S+ authentication failed: (?!Connection lost|Can't connect|Authentication backend error|Temporary)
ignoreregex = ^\s*\S+ postfix/\S+: warning: [^\[]*\[(?:127\.|::1\]|172\.(?:1[6-9]|2\d|3[01])\.)
`

// fail2banAction bans in DOCKER-USER. Docker forwards published ports to the
// containers before the INPUT chain, where Fail2ban bans by default, so a ban
// there never touches mail traffic. Every ban first puts the chain and its jump
// back if a firewall reload removed them: Fail2ban doesn't notice that itself,
// and would list bans that block nothing.
const fail2banAction = `# Vectis Mail Server: ban in front of Docker (written by "vectis fail2ban setup")
[Definition]
_jump = DOCKER-USER -p tcp -m multiport --dports <port> -j f2b-<name>
_ensure = iptables -w -N f2b-<name> 2>/dev/null
          iptables -w -C <_jump> 2>/dev/null || iptables -w -I <_jump>
actionstart = <_ensure>
actionstop = iptables -w -D <_jump>
             iptables -w -F f2b-<name>
             iptables -w -X f2b-<name>
actionban = <_ensure>
            iptables -w -C f2b-<name> -s <ip> -j DROP 2>/dev/null || iptables -w -I f2b-<name> 1 -s <ip> -j DROP
actionunban = ! iptables -w -C f2b-<name> -s <ip> -j DROP 2>/dev/null || iptables -w -D f2b-<name> -s <ip> -j DROP
`

// fail2banDropIn starts Fail2ban after Docker, which creates DOCKER-USER.
const fail2banDropIn = `# Written by "vectis fail2ban setup": the mail jail needs Docker's DOCKER-USER chain.
[Unit]
After=docker.service
`

// fail2banJail renders the jails. An empty mailLog leaves the mail jail out:
// Fail2ban refuses to start at all when a jail's log is missing.
//
//   - backend: Debian's default is systemd, which ignores logpath.
//   - logtimezone: the containers log in UTC whatever the host's zone. Without it
//     Fail2ban reads the lines as hours old, or in the future, and skips them.
//   - findtime: guessing is slow and spread out, so failures are counted over a
//     day. A repeat offender's ban doubles, up to a week.
func fail2banJail(sshPorts, mailLog string) string {
	j := `# Vectis Mail Server — Fail2ban jail configuration
# Written by "vectis fail2ban setup", which overwrites this file. Put your own
# settings in /etc/fail2ban/jail.local.

[sshd]
enabled  = true
port     = ` + sshPorts + `
filter   = sshd
logpath  = /var/log/auth.log
maxretry = 5
bantime  = 3600
findtime = 600
`
	if mailLog != "" {
		j += `
[vectis-mail]
enabled  = true
port     = ` + mailPorts + `
filter   = vectis-postfix
action   = vectis-docker-user[name=vectis-mail, port="` + mailPorts + `"]
backend  = auto
logpath  = ` + mailLog + `
logtimezone = UTC
maxretry = 10
findtime = 86400
bantime  = 3600
bantime.increment = true
bantime.maxtime   = 604800
`
	}
	return j
}

// parseSSHPorts reads the ports from `sshd -T` output, falling back to the
// service name.
func parseSSHPorts(out string) string {
	var ports []string
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && strings.EqualFold(f[0], "port") {
			if n, err := strconv.Atoi(f[1]); err == nil && n > 0 && n < 65536 {
				ports = append(ports, f[1])
			}
		}
	}
	if len(ports) == 0 {
		return "ssh"
	}
	return strings.Join(ports, ",")
}

// findMailLog returns the Postfix log's path on the host, waiting up to wait
// for Postfix to create it.
func findMailLog(wait time.Duration) string {
	path := defaultMailLog
	if out, err := exec.Command("docker", "volume", "inspect", "-f", "{{.Mountpoint}}", "vectis_postfix-logs").Output(); err == nil {
		if mp := strings.TrimSpace(string(out)); mp != "" {
			path = filepath.Join(mp, "mail.log")
		}
	}
	for deadline := time.Now().Add(wait); ; time.Sleep(time.Second) {
		if _, err := os.Stat(path); err == nil {
			return path
		}
		if time.Now().After(deadline) {
			return ""
		}
	}
}

// setupFail2ban writes the Vectis jails and restarts Fail2ban. root is "/"
// outside tests. noMail, when set, is why the mail jail can't be used. SSH stays
// protected whatever happens to the mail jail: one bad jail stops Fail2ban
// starting at all, so if the restart fails it is taken out again. The error is
// nil only when both jails are up.
func setupFail2ban(root, sshPorts, mailLog string, noMail error, restart func() error) error {
	write := func(path, content string) error {
		p := filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
			return err
		}
		return os.WriteFile(p, []byte(content), 0644)
	}
	const jailPath = "etc/fail2ban/jail.d/vectis.conf"
	if noMail == nil {
		for _, f := range []struct{ path, content string }{
			{"etc/fail2ban/filter.d/vectis-postfix.conf", fail2banFilter},
			{"etc/fail2ban/action.d/vectis-docker-user.conf", fail2banAction},
			{"etc/systemd/system/fail2ban.service.d/vectis.conf", fail2banDropIn},
			{jailPath, fail2banJail(sshPorts, mailLog)},
		} {
			if err := write(f.path, f.content); err != nil {
				return err
			}
		}
		if noMail = restart(); noMail == nil {
			return nil
		}
	}
	if err := write(jailPath, fail2banJail(sshPorts, "")); err != nil {
		return err
	}
	if err := restart(); err != nil {
		return err
	}
	return fmt.Errorf("only SSH is protected, not mailbox logins: %w", noMail)
}

func restartFail2ban() error {
	_ = exec.Command("systemctl", "daemon-reload").Run()
	if out, err := exec.Command("systemctl", "restart", "fail2ban").CombinedOutput(); err != nil {
		return fmt.Errorf("restart fail2ban: %w: %s", err, strings.TrimSpace(string(out)))
	}
	// systemctl returns before the jails are up, and Fail2ban only logs it when
	// a jail's firewall rule can't be added.
	checks := [][]string{{"fail2ban-client", "status", "sshd"}}
	if raw, err := os.ReadFile("/etc/fail2ban/jail.d/vectis.conf"); err == nil && strings.Contains(string(raw), "[vectis-mail]") {
		checks = append(checks, []string{"fail2ban-client", "status", "vectis-mail"},
			[]string{"iptables", "-w", "-C", "DOCKER-USER", "-p", "tcp", "-m", "multiport", "--dports", mailPorts, "-j", "f2b-vectis-mail"})
	}
	deadline := time.Now().Add(15 * time.Second)
	for _, c := range checks {
		for {
			out, err := exec.Command(c[0], c[1:]...).CombinedOutput()
			if err == nil {
				break
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("%s: %s (see /var/log/fail2ban.log)", strings.Join(c, " "), strings.TrimSpace(string(out)))
			}
			time.Sleep(time.Second)
		}
	}
	return nil
}

// configureFail2ban installs Fail2ban if needed and sets up the SSH and mail
// login jails. This is a host-level security measure per Architecture v1.4 §4.
func configureFail2ban(run func(*exec.Cmd) error, logWait time.Duration) error {
	if _, err := exec.LookPath("fail2ban-client"); err != nil {
		// Noninteractive: without a terminal debconf prints "unable to
		// initialize frontend: Dialog" and falls back anyway.
		installCmd := exec.Command("apt-get", "install", "-y", "-qq", "fail2ban")
		installCmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
		if err := run(installCmd); err != nil {
			return fmt.Errorf("could not install fail2ban: %w", err)
		}
	}
	var noMail error
	mailLog := findMailLog(logWait)
	if mailLog == "" {
		noMail = errors.New("the Postfix log doesn't exist yet, so run this again once mail is running")
	} else if err := exec.Command("iptables", "-w", "-n", "-L", "DOCKER-USER").Run(); err != nil {
		noMail = errors.New("the DOCKER-USER firewall chain is missing: is Docker running with iptables enabled?")
	}
	sshd, _ := exec.Command("sshd", "-T").Output()
	return setupFail2ban("/", parseSSHPorts(string(sshd)), mailLog, noMail, restartFail2ban)
}

var fail2banCmd = &cobra.Command{
	Use:   "fail2ban",
	Short: "Block addresses that keep guessing passwords",
}

var fail2banSetupCmd = &cobra.Command{
	Use:   "setup",
	Short: "Set up Fail2ban for SSH and mailbox logins (run as root on the host)",
	Long: `Set up Fail2ban on this server, replacing /etc/fail2ban/jail.d/vectis.conf.

An address with 10 refused mail logins in a day loses access to the mail login
ports (` + mailPorts + `) for an hour. The ban doubles each time, up to a week.
Inbound mail on port 25 is never blocked. SSH keeps its own limit, on the port
SSH really uses.

Settings in /etc/fail2ban/jail.local override these. To never ban an address,
add it to "ignoreip" there. To lift a ban:
  fail2ban-client set vectis-mail unbanip <address>`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		if os.Geteuid() != 0 {
			return errors.New("run this as root: sudo vectis fail2ban setup")
		}
		cmd.SilenceUsage = true
		run := func(c *exec.Cmd) error {
			out, err := c.CombinedOutput()
			if err != nil {
				return fmt.Errorf("%w: %s", err, lastLines(string(out), stepOutputTail))
			}
			return nil
		}
		if err := configureFail2ban(run, 0); err != nil {
			return err
		}
		fmt.Fprintln(cmd.OutOrStdout(), "Fail2ban is set up. To see who is blocked: fail2ban-client status vectis-mail")
		return nil
	},
}

func init() {
	fail2banCmd.AddCommand(fail2banSetupCmd)
	RootCmd.AddCommand(fail2banCmd)
}
