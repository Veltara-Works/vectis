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
	"slices"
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

// maxWebmailAnswer is more than webmail_account.php returns at most. The answer is in
// memory several times, and this container has 256 MB.
const maxWebmailAnswer = 20 << 20

// WebmailAction is what to do with the webmail data of an address.
type WebmailAction string

const (
	WebmailLook   WebmailAction = "look"   // only report whether there is any
	WebmailRemove WebmailAction = "remove" // delete it and end the webmail sessions
	WebmailExport WebmailAction = "export" // return it
)

// WebmailRequest asks for one thing about the webmail data of one address.
type WebmailRequest struct {
	Address string        `json:"address"`
	Action  WebmailAction `json:"action"`
	// Before limits WebmailRemove to what was created up to then (Unix time): a later
	// owner of the address may have signed in since the removal was ordered. 0: no limit.
	Before int64 `json:"before,omitempty"`
}

// WebmailAccount is what the webmail has of one address: contacts, signature, settings.
type WebmailAccount struct {
	Found    bool            `json:"found"`
	Off      bool            `json:"off,omitempty"`       // webmail is switched off, but its database is still there
	TooLarge bool            `json:"too_large,omitempty"` // for WebmailExport: too much to return it
	Data     json.RawMessage `json:"data,omitempty"`      // only for WebmailExport
}

// validWebmailAddress keeps out what can't be a mailbox. The address reaches the
// script as data, never as part of a command.
func validWebmailAddress(a string) bool {
	at := strings.LastIndexByte(a, '@')
	return at > 0 && at < len(a)-1 && len(a) <= 320 &&
		!strings.ContainsFunc(a, func(r rune) bool { return r <= ' ' || r == 0x7f })
}

// WebmailAccount looks for, deletes or returns the webmail data of an address. Without
// webmail on this server there is none.
func (dm *DockerManager) WebmailAccount(ctx context.Context, req WebmailRequest) (WebmailAccount, error) {
	var acc WebmailAccount
	info, err := dm.InspectContainer(ctx, "webmail")
	if err != nil || info.State.Status != "running" {
		if req.Before != 0 { // a deletion that is waiting goes on waiting, whatever the reason
			return WebmailAccount{Off: true}, nil
		}
		services, serr := dm.composeServices(ctx)
		if serr != nil {
			return acc, serr
		}
		if services["webmail"] {
			return acc, errors.New("the webmail container isn't running")
		}
		acc.Off, err = dm.volumeExists(ctx, "vectis_webmail-data")
		return acc, err
	}
	req.Address = strings.ToLower(req.Address)
	in, err := json.Marshal(req)
	if err != nil {
		return acc, err
	}
	// As www-data: files that root creates next to the database would lock webmail out of it.
	cmd := exec.CommandContext(ctx, "docker", "exec", "-i", "-u", "www-data", containerName("webmail"), "php", "-r", webmailAccountScript)
	var stdout, stderr bytes.Buffer
	cmd.Stdin, cmd.Stdout, cmd.Stderr = bytes.NewReader(in), &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return acc, fmt.Errorf("webmail account script: %w: %s", err, lastBytes(stderr.String(), 500))
	}
	return webmailResult(stdout.String())
}

func (dm *DockerManager) volumeExists(ctx context.Context, name string) (bool, error) {
	out, err := exec.CommandContext(ctx, "docker", "volume", "ls", "-q").Output()
	if err != nil {
		return false, fmt.Errorf("docker volume ls: %w", err)
	}
	return slices.Contains(strings.Fields(string(out)), name), nil
}

func webmailResult(out string) (WebmailAccount, error) {
	var acc WebmailAccount
	_, answer, ok := strings.Cut(out, webmailResultMark)
	if !ok {
		return acc, errors.New("webmail account script gave no answer")
	}
	answer, _, _ = strings.Cut(answer, "\n")
	if len(answer) > maxWebmailAnswer {
		return acc, errors.New("webmail account script: the answer is too long")
	}
	if err := json.Unmarshal([]byte(answer), &acc); err != nil {
		return acc, fmt.Errorf("webmail account script: %w", err)
	}
	return acc, nil
}

func lastBytes(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		s = s[len(s)-n:]
	}
	return s
}

// handleWebmailAccount looks for, deletes or returns what the webmail keeps about one
// address. The api has no docker socket (ADR-017). Like a reload, it doesn't depend
// on the state machine.
func (s *Server) handleWebmailAccount(w http.ResponseWriter, r *http.Request) {
	var req WebmailRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<10)).Decode(&req); err != nil || !validWebmailAddress(req.Address) ||
		!slices.Contains([]WebmailAction{WebmailLook, WebmailRemove, WebmailExport}, req.Action) {
		s.respondError(w, http.StatusBadRequest, "BAD_REQUEST", "invalid webmail account request")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), webmailAccountTimeout)
	defer cancel()
	acc, err := s.orch.docker.WebmailAccount(ctx, req)
	if err != nil {
		s.logger.Error("webmail account request failed", "action", req.Action, "error", err)
		s.respondError(w, http.StatusServiceUnavailable, "WEBMAIL_UNAVAILABLE", "the webmail didn't answer")
		return
	}
	s.respondJSON(w, http.StatusOK, map[string]any{"state": s.orch.State(), "data": acc})
}

// WebmailAccount asks the orchestrator for DockerManager.WebmailAccount.
func (c *Client) WebmailAccount(ctx context.Context, req WebmailRequest) (WebmailAccount, error) {
	var env struct {
		Data WebmailAccount `json:"data"`
	}
	body, err := json.Marshal(req)
	if err == nil {
		err = c.doJSONLimit(ctx, http.MethodPost, "/internal/webmail/account", bytes.NewReader(body), &env, maxWebmailAnswer+1<<20)
	}
	if err != nil {
		return WebmailAccount{}, fmt.Errorf("webmail account: %w", err)
	}
	return env.Data, nil
}
