package mail

import "fmt"

// NotificationSender wraps a Sender to send product notification emails.
type NotificationSender struct {
	sender   *Sender
	hostname string
}

// NewNotificationSender creates a NotificationSender.
func NewNotificationSender(sender *Sender, hostname string) *NotificationSender {
	return &NotificationSender{sender: sender, hostname: hostname}
}

func (n *NotificationSender) from() Address {
	return Address{Name: "Vectis Mail", Email: "noreply@" + n.hostname}
}

// SendPasswordReset sends a password reset email with the reset link.
func (n *NotificationSender) SendPasswordReset(toEmail, resetToken string) error {
	// The admin UI serves this page (web/src/pages/ResetPassword.tsx); it
	// also accepts the old /reset-password path from emails sent before v0.1.68.
	resetURL := fmt.Sprintf("https://%s/admin/reset-password?token=%s", n.hostname, resetToken)

	msg := &Message{
		From:    n.from(),
		To:      []Address{{Email: toEmail}},
		Subject: "Password Reset — " + n.hostname,
		TextBody: fmt.Sprintf(`You requested a password reset for your admin account on %s.

Click the link below to set a new password:

  %s

This link expires in 1 hour. If you did not request a reset, ignore this email.

— Vectis Mail Server
`, n.hostname, resetURL),
		HTMLBody: fmt.Sprintf(`<div style="font-family:sans-serif;max-width:520px;margin:0 auto;padding:20px">
<h2 style="color:#1a1a2e">Password Reset</h2>
<p>You requested a password reset for your admin account on <strong>%s</strong>.</p>
<p><a href="%s" style="display:inline-block;background:#4361ee;color:#fff;padding:10px 24px;border-radius:6px;text-decoration:none;font-weight:bold">Reset Password</a></p>
<p style="color:#666;font-size:13px">This link expires in 1 hour. If you did not request a reset, ignore this email.</p>
<hr style="border:none;border-top:1px solid #eee;margin:20px 0">
<p style="color:#999;font-size:12px">Vectis Mail Server &mdash; %s</p>
</div>`, n.hostname, resetURL, n.hostname),
	}

	_, err := n.sender.Send(msg)
	return err
}

// SendDomainVerified sends a confirmation after a domain passes DNS verification.
func (n *NotificationSender) SendDomainVerified(toEmail, domainName string) error {
	dashboardURL := fmt.Sprintf("https://%s/domains", n.hostname)

	msg := &Message{
		From:    n.from(),
		To:      []Address{{Email: toEmail}},
		Subject: fmt.Sprintf("Domain Verified — %s", domainName),
		TextBody: fmt.Sprintf(`Your domain %s has been verified on %s.

DNS ownership has been confirmed. The domain is now fully active for
sending and receiving email.

Manage your domain: %s

— Vectis Mail Server
`, domainName, n.hostname, dashboardURL),
		HTMLBody: fmt.Sprintf(`<div style="font-family:sans-serif;max-width:520px;margin:0 auto;padding:20px">
<h2 style="color:#1a1a2e">Domain Verified &#10003;</h2>
<p>Your domain <strong>%s</strong> has been verified on <strong>%s</strong>.</p>
<p>DNS ownership has been confirmed. The domain is now fully active for sending and receiving email.</p>
<p><a href="%s" style="display:inline-block;background:#4361ee;color:#fff;padding:10px 24px;border-radius:6px;text-decoration:none;font-weight:bold">Manage Domain</a></p>
<hr style="border:none;border-top:1px solid #eee;margin:20px 0">
<p style="color:#999;font-size:12px">Vectis Mail Server &mdash; %s</p>
</div>`, domainName, n.hostname, dashboardURL, n.hostname),
	}

	_, err := n.sender.Send(msg)
	return err
}

// SendBackupComplete notifies admin that a backup finished.
func (n *NotificationSender) SendBackupComplete(toEmail, snapshotPath string, sizeMB int64, durationSecs int) error {
	msg := &Message{
		From:    n.from(),
		To:      []Address{{Email: toEmail}},
		Subject: fmt.Sprintf("Backup Complete — %s", n.hostname),
		TextBody: fmt.Sprintf(`A backup completed successfully on %s.

Snapshot : %s
Size     : %d MB
Duration : %d seconds

— Vectis Mail Server
`, n.hostname, snapshotPath, sizeMB, durationSecs),
	}

	_, err := n.sender.Send(msg)
	return err
}

// SendBackupFailed notifies admin that a backup failed.
func (n *NotificationSender) SendBackupFailed(toEmail, errorMsg string) error {
	msg := &Message{
		From:    n.from(),
		To:      []Address{{Email: toEmail}},
		Subject: fmt.Sprintf("[ALERT] Backup Failed — %s", n.hostname),
		TextBody: fmt.Sprintf(`A backup failed on %s.

Error: %s

Check server logs for details:
  vectis logs api | grep backup

— Vectis Mail Server
`, n.hostname, errorMsg),
	}

	_, err := n.sender.Send(msg)
	return err
}

// SendCertWarning tells the admin that the server's TLS certificate is about to
// expire, has expired, or was never issued. message says which, and for what.
func (n *NotificationSender) SendCertWarning(toEmail, message string, ownCertificate bool) error {
	help := fmt.Sprintf(`Let's Encrypt certificates renew by themselves. If that stopped working, the
reason is usually in the log of the web server:
  sudo docker logs vectis-traefik 2>&1 | grep -i acme

A common cause is that port 80 can't be reached from the internet, or that
%s no longer points to this server.`, n.hostname)
	if ownCertificate {
		help = `This server uses your own certificate (tls.cert_path and tls.key_path in
config.yaml). To see if something is wrong with these two files:
  sudo vectis config validate

To renew the certificate, put the new files in the place of the old ones. The
server loads them within a minute. If it doesn't:
  sudo docker restart vectis-cert-extractor`
	}
	msg := &Message{
		From:    n.from(),
		To:      []Address{{Email: toEmail}},
		Subject: fmt.Sprintf("[ALERT] TLS certificate — %s", n.hostname),
		TextBody: fmt.Sprintf(`%s

See which certificate each service uses, on the server:
  sudo vectis tls status

%s

This email is sent once a day until the problem is solved.

— Vectis Mail Server (%s)
`, message, help, n.hostname),
	}

	_, err := n.sender.Send(msg)
	return err
}

// SendUpdateAvailable tells the admin a newer Vectis release exists. Sent once
// per release by internal/updatecheck.
func (n *NotificationSender) SendUpdateAvailable(toEmail, currentVersion, newVersion, releaseNotesURL string) error {
	notes := ""
	if releaseNotesURL != "" {
		notes = "What's in it:\n  " + releaseNotesURL + "\n\n"
	}
	msg := &Message{
		From:    n.from(),
		To:      []Address{{Email: toEmail}},
		Subject: fmt.Sprintf("Vectis %s is available (you're on %s)", newVersion, currentVersion),
		TextBody: fmt.Sprintf(`A newer Vectis release is available for %s.

  Running:   %s
  Available: %s

%sTo update, open the admin dashboard's Updates page:
  https://%s/admin/updates

or on the server:
  sudo vectis update plan
  sudo vectis update apply

The update takes a database snapshot first and rolls itself back if the
health check fails.

You'll get this email once per release. To stop these emails, switch them off
on the dashboard's Updates page.

— Vectis Mail Server (%s)
`, n.hostname, currentVersion, newVersion, notes, n.hostname, n.hostname),
	}

	_, err := n.sender.Send(msg)
	return err
}
