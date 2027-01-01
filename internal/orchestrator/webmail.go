package orchestrator

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"strings"
	"time"
)

// webmailAccountScript runs inside the webmail container. Roundcube has its own
// bin/deluser.sh, but that one reads an address such as --age=1@example.com as an
// option and then deletes other people's accounts.
//
//go:embed webmail_account.php
var webmailAccountScript string

// webmailResultMark starts the line with the script's answer. Roundcube can log to
// the same output.
const webmailResultMark = "VECTIS-RESULT "

// webmailAccountTimeout stays below the 30 s the server has to write its answer.
const webmailAccountTimeout = 20 * time.Second

type webmailAccountRequest struct {
	Address string `json:"address"`
	Remove  bool   `json:"remove"`
}

// validWebmailAddress keeps out what can't be a mailbox. The address reaches the
// script as data, never as part of a command.
func validWebmailAddress(a string) bool {
	at := strings.LastIndexByte(a, '@')
	return at > 0 && at < len(a)-1 && len(a) <= 320 &&
		!strings.ContainsFunc(a, func(r rune) bool { return r <= ' ' || r == 0x7f })
}

// WebmailAccount reports whether the webmail has contacts, a signature and settings
// of address. With remove it deletes them and ends the address's webmail sessions.
// Without webmail on this server the answer is false.
func (dm *DockerManager) WebmailAccount(ctx context.Context, address string, remove bool) (bool, error) {
	info, err := dm.InspectContainer(ctx, "webmail")
	if err != nil || info.State.Status != "running" {
		services, serr := dm.composeServices(ctx)
		if serr != nil {
			return false, serr
		}
		if !services["webmail"] {
			return false, nil
		}
		return false, errors.New("the webmail container isn't running")
	}
	in, err := json.Marshal(webmailAccountRequest{Address: strings.ToLower(address), Remove: remove})
	if err != nil {
		return false, err
	}
	// As www-data: files that root creates next to the database would lock webmail out of it.
	cmd := exec.CommandContext(ctx, "docker", "exec", "-i", "-u", "www-data", containerName("webmail"), "php", "-r", webmailAccountScript)
	var stdout, stderr bytes.Buffer
	cmd.Stdin, cmd.Stdout, cmd.Stderr = bytes.NewReader(in), &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return false, fmt.Errorf("webmail account script: %w: %s", err, lastBytes(stderr.String()+stdout.String(), 500))
	}
	return webmailResult(stdout.String())
}

func webmailResult(out string) (bool, error) {
	_, answer, ok := strings.Cut(out, webmailResultMark)
	if !ok {
		return false, fmt.Errorf("webmail account script gave no answer: %s", lastBytes(out, 500))
	}
	answer, _, _ = strings.Cut(answer, "\n")
	var res struct {
		Found bool `json:"found"`
	}
	if err := json.Unmarshal([]byte(answer), &res); err != nil {
		return false, fmt.Errorf("webmail account script: %w", err)
	}
	return res.Found, nil
}

func lastBytes(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		s = s[len(s)-n:]
	}
	return s
}

// handleWebmailAccount looks for, or deletes, what the webmail keeps about one
// address. The api has no docker socket (ADR-017). Like a reload, it doesn't depend
// on the state machine.
func (s *Server) handleWebmailAccount(w http.ResponseWriter, r *http.Request) {
	var req webmailAccountRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<10)).Decode(&req); err != nil || !validWebmailAddress(req.Address) {
		s.respondError(w, http.StatusBadRequest, "BAD_REQUEST", "invalid webmail account request")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), webmailAccountTimeout)
	defer cancel()
	found, err := s.orch.docker.WebmailAccount(ctx, req.Address, req.Remove)
	if err != nil {
		s.logger.Error("webmail account request failed", "remove", req.Remove, "error", err)
		s.respondError(w, http.StatusServiceUnavailable, "WEBMAIL_UNAVAILABLE", "the webmail didn't answer")
		return
	}
	s.respondJSON(w, http.StatusOK, map[string]any{"state": s.orch.State(), "data": map[string]bool{"found": found}})
}

// WebmailAccount asks the orchestrator for DockerManager.WebmailAccount.
func (c *Client) WebmailAccount(ctx context.Context, address string, remove bool) (bool, error) {
	body, err := json.Marshal(webmailAccountRequest{Address: address, Remove: remove})
	if err != nil {
		return false, err
	}
	var env struct {
		Data struct {
			Found bool `json:"found"`
		} `json:"data"`
	}
	if err := c.doJSONWithBody(ctx, http.MethodPost, "/internal/webmail/account", bytes.NewReader(body), &env); err != nil {
		return false, fmt.Errorf("webmail account: %w", err)
	}
	return env.Data.Found, nil
}
