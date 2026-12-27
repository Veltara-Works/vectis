//go:build integration

package api

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http/httptest"
	"net/textproto"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Veltara-Works/vectis/internal/database"
	"github.com/Veltara-Works/vectis/internal/mail"
	"github.com/Veltara-Works/vectis/internal/repository"
)

// fakePostfix accepts one message per queue id and answers like Postfix.
func fakePostfix(t *testing.T, queueIDs ...string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	serve := func(c *textproto.Conn, queueID string) {
		defer c.Close()
		c.PrintfLine("220 test")
		for {
			line, err := c.ReadLine()
			switch {
			case err != nil:
				return
			case line == "DATA":
				c.PrintfLine("354 go ahead")
				c.ReadDotBytes()
				c.PrintfLine("250 2.0.0 Ok: queued as %s", queueID)
			case line == "QUIT":
				c.PrintfLine("221 bye")
				return
			default:
				c.PrintfLine("250 ok")
			}
		}
	}
	go func() {
		for _, id := range queueIDs {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			serve(textproto.NewConn(c), id)
		}
	}()
	return ln.Addr().String()
}

// From the send API through Postfix's log to the status of the message. If one
// of the links breaks, all delivery reports stop without an error.
func TestDeliveryReports(t *testing.T) {
	ctx := context.Background()
	env := func(k, d string) string {
		if v := os.Getenv(k); v != "" {
			return v
		}
		return d
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	db := database.Config{Host: env("VECTIS_TEST_PG_HOST", "127.0.0.1"), Port: 5432, Name: env("VECTIS_TEST_PG_DB", "vectis"),
		User: env("VECTIS_TEST_PG_USER", "postgres"), Password: env("VECTIS_TEST_PG_PASSWORD", "vectis_dev_super")}
	pool, err := database.NewPool(ctx, db, logger)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := database.RunMigrations(db.DSN(), logger); err != nil {
		t.Fatal(err)
	}
	vk, err := database.NewValkeyClient(database.ValkeyConfig{Host: env("VECTIS_TEST_VK_HOST", "127.0.0.1"), Port: 6379,
		Password: env("VECTIS_TEST_VK_PASSWORD", "vectis_dev_valkey")}, logger)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(vk.Close)

	suffix := fmt.Sprintf("%d.test", time.Now().UnixNano())
	admins, domains := repository.NewAdminRepo(pool), repository.NewDomainRepo(pool)
	admin, err := admins.Create(ctx, repository.AdminCreate{Email: "reports@" + suffix, PasswordHash: "x"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { admins.Delete(ctx, admin.ID) })
	domain, err := domains.Create(ctx, repository.DomainCreate{Name: suffix})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { domains.Delete(ctx, domain.ID) })

	log := filepath.Join(t.TempDir(), "maillog")
	if err := os.WriteFile(log, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	start := func() *Server {
		s := New(pool, vk, Config{ListenAddr: ":0", Hostname: "mail.test", CookieSecret: "test-secret-32-chars-minimum-1234",
			DKIMBasePath: t.TempDir(), PostfixLogPath: log}, logger)
		s.StartPostfixLogTailer()
		t.Cleanup(s.StopPostfixLogTailer)
		return s
	}
	s := start()
	s.mailSender = mail.NewSender(fakePostfix(t, "AAAA01", "AAAA02"), "mail.test", logger)
	send := func() string {
		t.Helper()
		out := s.sendMessage(httptest.NewRequest("POST", "/api/v1/send", nil), sendRequest{From: mail.Address{Email: "app@" + suffix},
			To: []mail.Address{{Email: "bob@" + suffix}}, Subject: "s", TextBody: "b"}, admin.ID, "super_admin", "", "192.0.2.1", sendVariant{auditAction: "mail.send"})
		if out.code != "" {
			t.Fatalf("send: %+v", out)
		}
		return out.messageID
	}
	// logUntil adds the lines to Postfix's log until the sent message has the
	// status. Again and again, because the log is read from wherever it ends
	// when the reader opens it.
	logUntil := func(messageID, status string, lines ...string) {
		t.Helper()
		f, err := os.OpenFile(log, os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		var got string
		for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
			if err := pool.QueryRow(ctx, `SELECT status FROM messages WHERE message_id = $1 AND direction = 'outbound'`, messageID).Scan(&got); err != nil {
				t.Fatal(err)
			}
			if got == status {
				return
			}
			fmt.Fprintln(f, strings.ReplaceAll(strings.Join(lines, "\n"), "MESSAGE-ID", messageID))
		}
		t.Fatalf("status = %q, want %q", got, status)
	}

	// To an address on this server, so there is a row for the received copy too.
	local := send()
	if err := repository.NewMessageRepo(pool).Create(ctx, &repository.Message{DomainID: domain.ID, MessageID: local, Direction: "inbound",
		Sender: "app@" + suffix, Recipients: []string{"bob@" + suffix}, Status: "delivered", CreatedAt: time.Now().Add(time.Second)}); err != nil {
		t.Fatal(err)
	}
	logUntil(local, "delivered",
		"postfix/cleanup[1]: AAAA01: message-id=<MESSAGE-ID>",
		"postfix/lmtp[2]: AAAA01: to=<bob@x.test>, relay=dovecot[192.0.2.5]:24, delay=0.1, dsn=2.0.0, status=sent (250 2.0.0 Saved)")

	// Postfix gives up on a message that was already waiting when the API started.
	waiting := send()
	deferred := "postfix/smtp[3]: AAAA02: to=<bob@x.test>, relay=none, delay=9, dsn=4.4.1, status=deferred (connect to x.test[192.0.2.6]:25: Connection timed out)"
	logUntil(waiting, "queued", "postfix/cleanup[1]: AAAA02: message-id=<MESSAGE-ID>", deferred)
	s.StopPostfixLogTailer()
	start()
	logUntil(waiting, "failed", deferred, "postfix/qmgr[4]: AAAA02: from=<app@x.test>, status=expired, returned to sender")

	var failed int // counted after the status is set
	for end := time.Now().Add(5 * time.Second); failed == 0 && time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if err := pool.QueryRow(ctx, `SELECT COALESCE(sum(failed), 0) FROM mail_stats WHERE domain_id = $1`, domain.ID).Scan(&failed); err != nil {
			t.Fatal(err)
		}
	}
	if failed != 1 {
		t.Errorf("Analytics counts %d failed, want 1", failed)
	}
}
