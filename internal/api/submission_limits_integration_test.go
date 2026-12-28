//go:build integration

package api_test

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Veltara-Works/vectis/internal/repository"
)

// Asks the policy server the way Postfix does at the end of every message sent
// with a mailbox login: each recipient counts towards the mailbox's hourly
// limit, and "Resume Sending" starts the count again.
func TestSubmissionPolicy_CountsRecipients(t *testing.T) {
	// The count is per clock hour: don't start just before the next one.
	if left := time.Until(time.Now().UTC().Truncate(time.Hour).Add(time.Hour)); left < 20*time.Second {
		time.Sleep(left)
	}
	env := setupTestEnv(t)
	ctx := context.Background()
	domainID, domain := seedDomain(t, env)
	mailboxes := repository.NewMailboxRepo(env.pool)
	mb, err := mailboxes.Create(ctx, repository.MailboxCreate{DomainID: domainID, LocalPart: "busy", PasswordHash: "x"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { mailboxes.Delete(context.Background(), mb.ID) })

	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := free.Addr().String()
	free.Close()
	t.Setenv("VECTIS_POLICY_LISTEN", addr)
	env.server.StartPolicyServer()
	t.Cleanup(env.server.StopPolicyServer)

	message := 0
	send := func(recipients int, want string, wantSuspended bool) {
		t.Helper()
		message++
		conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		fmt.Fprintf(conn, "request=smtpd_access_policy\nprotocol_state=DATA\ninstance=%d\nsasl_username=busy@%s\nsender=busy@%s\nrecipient_count=%d\n\n",
			message, domain, domain, recipients)
		answer, err := bufio.NewReader(conn).ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		suspended, _, err := repository.NewAbuseRepo(env.pool).IsMailboxSuspended(ctx, mb.ID)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(answer, "action="+want) || suspended != wantSuspended {
			t.Errorf("message to %d recipients: %q, suspended %v; want %q, %v", recipients, answer, suspended, want, wantSuspended)
		}
	}

	send(501, "554 5.5.3 Too many recipients", false) // can never be sent; not held against the mailbox
	send(300, "DUNNO", false)
	send(300, "554 5.7.1 Sending from this mailbox is suspended", true)

	resume := func(resp *http.Response, wantReset bool) {
		t.Helper()
		if data, _ := parseBody(t, resp)["data"].(map[string]any); resp.StatusCode != 200 || data["count_reset"] != wantReset {
			t.Fatalf("resume sending: %d %v, want count_reset %v", resp.StatusCode, data, wantReset)
		}
	}
	path := "/api/v1/abuse/mailboxes/" + mb.ID + "/unsuspend"
	key, _ := mintKey(t, env, nil)
	session := env.cookie
	env.cookie = ""
	resume(env.doRequestWithHeader(t, "POST", path, "", "Authorization", "Bearer "+key), false)
	send(1, "554 5.7.1 Sending from this mailbox is suspended", true) // the limit holds for a key
	env.cookie = session
	resume(env.doRequest(t, "POST", path, ""), true)
	send(500, "DUNNO", false)
	send(1, "554 5.7.1 Sending from this mailbox is suspended", true)
}
