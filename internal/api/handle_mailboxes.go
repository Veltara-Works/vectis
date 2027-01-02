package api

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/Veltara-Works/vectis/internal/auth"
	"github.com/Veltara-Works/vectis/internal/maildir"
	"github.com/Veltara-Works/vectis/internal/repository"
	"github.com/Veltara-Works/vectis/internal/validonx"
	"github.com/Veltara-Works/vectis/internal/webmail"
)

// mailRoot is where Dovecot keeps mail: mailRoot/<domain>/<local part>/Maildir.
const mailRoot = "/var/vectis/mail"

var localPartRe = regexp.MustCompile(`^[a-zA-Z0-9.!#$%&'*+=?^_` + "`" + `{|}~-]+$`)

// validLocalPart reports whether s can name a mailbox. RFC 5322 also allows "/",
// but the local part becomes a directory name, so "/", "." and ".." are refused:
// they would let a mailbox point at another domain's mail.
func validLocalPart(s string) bool {
	return len(s) <= 64 && localPartRe.MatchString(s) && maildir.SafeSegment(s)
}

type createMailboxRequest struct {
	DomainID    string  `json:"domain_id"`
	LocalPart   string  `json:"local_part"`
	Password    string  `json:"password"`
	DisplayName *string `json:"display_name,omitempty"`
	QuotaMB     *int    `json:"quota_mb,omitempty"`

	// ExistingMail says what happens to the mail, filter rules and webmail data an
	// earlier mailbox with this address left: "delete", or "keep" to give it to the new mailbox.
	ExistingMail string `json:"existing_mail,omitempty"`
}

type updateMailboxRequest struct {
	Password    *string `json:"password,omitempty"`
	DisplayName *string `json:"display_name,omitempty"`
	QuotaMB     *int    `json:"quota_mb,omitempty"`
	Active      *bool   `json:"active,omitempty"`
}

func (s *Server) handleListMailboxes(w http.ResponseWriter, r *http.Request) {
	domainID := r.URL.Query().Get("domain_id")
	if domainID == "" {
		respondError(w, r, http.StatusBadRequest, "MISSING_FIELDS", "domain_id query parameter is required")
		return
	}
	if !s.canAccessDomain(r.Context(), domainID) {
		respondError(w, r, http.StatusForbidden, "FORBIDDEN", "You do not have access to this domain")
		return
	}

	page, err := parsePagination(r)
	if err != nil {
		respondError(w, r, http.StatusBadRequest, "INVALID_PAGINATION", err.Error())
		return
	}

	mailboxes, err := s.mailboxes.ListByDomainPaginated(r.Context(), domainID, repository.PaginationParams{
		Cursor: page.Cursor,
		Limit:  page.Limit,
	})
	if err != nil {
		s.logger.Error("list mailboxes failed", "error", err)
		respondError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to list mailboxes")
		return
	}

	respondPaginatedSlice(w, r, http.StatusOK, mailboxes, page.Limit, func(m repository.Mailbox) time.Time { return m.CreatedAt })
}

// provisionMaildir creates the Maildir cur/new/tmp tree for a mailbox and chowns
// the domain tree to vmail (uid/gid 5000). Failures are logged, not fatal —
// Dovecot also creates the Maildir on first delivery. Returns the Maildir base
// path, or "" without touching the disk if the name isn't safe as a directory.
// Shared by the admin create handler and SCIM provisioning so both lay
// down identical on-disk storage.
func (s *Server) provisionMaildir(domainName, localPart string) string {
	userDir, ok := maildir.UserDir(mailRoot, domainName, localPart)
	if !ok {
		s.logger.Error("refusing to create Maildir: unsafe path", "domain", domainName, "local_part", localPart)
		return ""
	}
	domainDir := filepath.Dir(userDir)
	maildirBase := filepath.Join(userDir, "Maildir")
	for _, sub := range []string{"cur", "new", "tmp"} {
		if err := os.MkdirAll(filepath.Join(maildirBase, sub), 0700); err != nil {
			s.logger.Warn("failed to create Maildir", "path", maildirBase, "error", err)
		}
	}
	// Ownership to vmail (5000:5000) from the domain dir down.
	_ = filepath.Walk(domainDir, func(path string, info os.FileInfo, walkErr error) error {
		if walkErr == nil {
			os.Chown(path, 5000, 5000)
		}
		return nil
	})
	return maildirBase
}

func (s *Server) handleCreateMailbox(w http.ResponseWriter, r *http.Request) {
	var req createMailboxRequest
	if err := decodeJSON(r, &req); err != nil {
		respondError(w, r, http.StatusBadRequest, "INVALID_JSON", "Invalid JSON request body")
		return
	}

	if req.DomainID == "" || req.LocalPart == "" || req.Password == "" {
		respondError(w, r, http.StatusBadRequest, "MISSING_FIELDS", "domain_id, local_part, and password are required")
		return
	}
	if !s.canAccessDomain(r.Context(), req.DomainID) {
		respondError(w, r, http.StatusForbidden, "FORBIDDEN", "You do not have access to this domain")
		return
	}
	if len(req.LocalPart) > 64 {
		respondError(w, r, http.StatusBadRequest, "INVALID_LOCAL_PART", "Local part must be 64 characters or fewer")
		return
	}
	if !validLocalPart(req.LocalPart) {
		respondError(w, r, http.StatusBadRequest, "INVALID_LOCAL_PART", "Invalid local part format")
		return
	}
	req.LocalPart = repository.NormalizeLocalPart(req.LocalPart)
	if err := auth.ValidatePasswordStrength(req.Password); err != nil {
		respondError(w, r, http.StatusBadRequest, "WEAK_PASSWORD", err.Error())
		return
	}

	// Check domain exists and is active.
	domain, err := s.domains.GetByID(r.Context(), req.DomainID)
	if err != nil {
		s.logger.Error("get domain failed", "error", err)
		respondError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to verify domain")
		return
	}
	if domain == nil {
		respondError(w, r, http.StatusBadRequest, "DOMAIN_NOT_FOUND", "Domain does not exist")
		return
	}
	if !domain.Active {
		respondError(w, r, http.StatusBadRequest, "DOMAIN_INACTIVE", "Domain is not active")
		return
	}

	// Mailbox cap enforcement.
	// Pro/Enterprise: respects domain.MaxMailboxes if set, else unlimited.
	// Free: hard cap of 25 per domain regardless of domain.MaxMailboxes,
	// to handle Pro→Free downgrades on domains created with unlimited quota.
	// Existing 26+ mailboxes are not retroactively suspended; only NEW
	// creations past the cap are blocked.
	tier, _ := s.featureGate.ResolveTier(r.Context())
	effectiveCap := -1 // -1 = unlimited
	if domain.MaxMailboxes != nil {
		effectiveCap = *domain.MaxMailboxes
	}
	if tier == validonx.TierFree {
		if effectiveCap < 0 || effectiveCap > starterMaxMailboxesPerDomain {
			effectiveCap = starterMaxMailboxesPerDomain
		}
	}
	if effectiveCap >= 0 {
		count, _ := s.domains.CountMailboxes(r.Context(), req.DomainID)
		if count >= effectiveCap {
			code := "MAILBOX_LIMIT_REACHED"
			msg := fmt.Sprintf("Domain has reached its mailbox limit of %d", effectiveCap)
			if tier == validonx.TierFree {
				code = "LIMIT_EXCEEDED"
				msg = fmt.Sprintf("Starter plan allows up to %d mailboxes per domain. Upgrade to Pro for unlimited mailboxes.", effectiveCap)
			}
			respondError(w, r, http.StatusForbidden, code, msg)
			return
		}
	}

	// Check uniqueness.
	existing, err := s.mailboxes.GetByEmail(r.Context(), req.DomainID, req.LocalPart)
	if err != nil { // not "there is none": what an earlier mailbox left may be deleted below
		s.logger.Error("look for the mailbox failed", "error", err)
		respondError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to check whether the mailbox exists")
		return
	}
	if existing != nil {
		respondError(w, r, http.StatusConflict, "MAILBOX_EXISTS",
			fmt.Sprintf("Mailbox %s@%s already exists", req.LocalPart, domain.Name))
		return
	}
	if !s.mailboxGetsItsMail(w, r, domain, req.LocalPart) {
		return
	}

	// Hash password.
	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		s.logger.Error("hash password failed", "error", err)
		respondError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to hash password")
		return
	}
	if req.ExistingMail == existingMailDelete {
		// Once mail is deleted, the mailbox is also created, even if the caller hangs up.
		slowAnswer(w)
		r = r.WithContext(context.WithoutCancel(r.Context()))
	}
	if !s.oldMailDecided(w, r, domain, req.LocalPart, req.ExistingMail) {
		return
	}

	mailbox, err := s.mailboxes.Create(r.Context(), repository.MailboxCreate{
		DomainID:     req.DomainID,
		LocalPart:    req.LocalPart,
		PasswordHash: hash,
		DisplayName:  req.DisplayName,
		QuotaMB:      req.QuotaMB,
	})
	if err != nil {
		s.logger.Error("create mailbox failed", "error", err)
		respondError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to create mailbox")
		return
	}

	// Create Maildir structure on disk + set vmail ownership (Spec A.4 step 6).
	maildirBase := s.provisionMaildir(domain.Name, req.LocalPart)

	// Deliver a welcome email directly to the new Maildir.
	email := fmt.Sprintf("%s@%s", req.LocalPart, domain.Name)
	if maildirBase != "" {
		if err := s.deliverWelcomeEmail(maildirBase, email, domain.Name); err != nil {
			s.logger.Warn("failed to deliver welcome email", "mailbox", email, "error", err)
		}
	}

	adminID := getAdminID(r.Context())
	ip := clientIP(r)
	s.audit.Log(r.Context(), &adminID, "mailbox.create", "mailbox", &mailbox.ID,
		map[string]string{"local_part": req.LocalPart, "domain": domain.Name}, &ip)

	respond(w, r, http.StatusCreated, mailbox)
}

// requireMailboxAccess fetches the mailbox by ID and verifies the caller may
// access its domain. On any failure it writes the error response and returns
// ok=false. Guards the by-ID handlers against cross-domain IDOR (audit P3-M1):
// the List/Create paths already gate on canAccessDomain, but Get/Update/Delete
// acted on a caller-supplied UUID without checking domain ownership.
func (s *Server) requireMailboxAccess(w http.ResponseWriter, r *http.Request, mailboxID string) (*repository.Mailbox, bool) {
	mailbox, err := s.mailboxes.GetByID(r.Context(), mailboxID)
	if err != nil {
		s.logger.Error("get mailbox failed", "error", err)
		respondError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to get mailbox")
		return nil, false
	}
	if mailbox == nil {
		respondError(w, r, http.StatusNotFound, "NOT_FOUND", "Mailbox not found")
		return nil, false
	}
	if !s.canAccessDomain(r.Context(), mailbox.DomainID) {
		respondError(w, r, http.StatusForbidden, "FORBIDDEN", "You do not have access to this mailbox")
		return nil, false
	}
	return mailbox, true
}

func (s *Server) handleGetMailbox(w http.ResponseWriter, r *http.Request) {
	mailboxID := chi.URLParam(r, "mailboxID")
	mailbox, ok := s.requireMailboxAccess(w, r, mailboxID)
	if !ok {
		return
	}
	respond(w, r, http.StatusOK, mailbox)
}

func (s *Server) handleUpdateMailbox(w http.ResponseWriter, r *http.Request) {
	mailboxID := chi.URLParam(r, "mailboxID")

	current, ok := s.requireMailboxAccess(w, r, mailboxID)
	if !ok {
		return
	}

	var req updateMailboxRequest
	if err := decodeJSON(r, &req); err != nil {
		respondError(w, r, http.StatusBadRequest, "INVALID_JSON", "Invalid JSON request body")
		return
	}

	update := repository.MailboxUpdate{
		DisplayName: req.DisplayName,
		QuotaMB:     req.QuotaMB,
		Active:      req.Active,
	}

	// Hash new password if provided.
	if req.Password != nil {
		if err := auth.ValidatePasswordStrength(*req.Password); err != nil {
			respondError(w, r, http.StatusBadRequest, "WEAK_PASSWORD", err.Error())
			return
		}
		hash, err := auth.HashPassword(*req.Password)
		if err != nil {
			s.logger.Error("hash password failed", "error", err)
			respondError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to hash password")
			return
		}
		update.PasswordHash = &hash
	}
	if req.Active != nil && *req.Active && !current.Active {
		domain, err := s.domains.GetByID(r.Context(), current.DomainID)
		if err != nil || domain == nil {
			s.logger.Error("get domain failed", "error", err)
			respondError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to get domain")
			return
		}
		if !s.mailboxGetsItsMail(w, r, domain, current.LocalPart) {
			return
		}
	}

	mailbox, err := s.mailboxes.Update(r.Context(), mailboxID, update)
	if err != nil {
		s.logger.Error("update mailbox failed", "error", err)
		respondError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to update mailbox")
		return
	}
	if mailbox == nil {
		respondError(w, r, http.StatusNotFound, "NOT_FOUND", "Mailbox not found")
		return
	}

	adminID := getAdminID(r.Context())
	ip := clientIP(r)
	s.audit.Log(r.Context(), &adminID, "mailbox.update", "mailbox", &mailboxID, nil, &ip)

	respond(w, r, http.StatusOK, mailbox)
}

func (s *Server) handleDeleteMailbox(w http.ResponseWriter, r *http.Request) {
	mailboxID := chi.URLParam(r, "mailboxID")

	// Require confirmation header (Spec A.4).
	if r.Header.Get("X-Confirm-Delete") != "true" {
		respondError(w, r, http.StatusBadRequest, "CONFIRMATION_REQUIRED",
			"Set X-Confirm-Delete: true header to confirm deletion")
		return
	}

	// The API guide used to offer {"archive": true} here, which was never built.
	// Refuse it: ignoring it deletes mail the caller believes is being kept.
	var req struct {
		Archive any `json:"archive"`
	}
	if err := decodeJSON(r, &req); err != nil && !errors.Is(err, io.EOF) {
		respondError(w, r, http.StatusBadRequest, "INVALID_JSON", "Invalid JSON request body. Nothing was deleted.")
		return
	}
	if req.Archive != nil && req.Archive != false {
		respondError(w, r, http.StatusBadRequest, "ARCHIVE_NOT_SUPPORTED",
			"Archiving isn't supported, so nothing was deleted. Save a copy of the mail first, then repeat the request without \"archive\".")
		return
	}

	mb, ok := s.requireMailboxAccess(w, r, mailboxID)
	if !ok {
		return
	}

	deleted, err := s.mailboxes.Delete(r.Context(), mailboxID)
	if err != nil {
		s.logger.Error("delete mailbox failed", "error", err)
		respondError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to delete mailbox")
		return
	}
	if !deleted {
		respondError(w, r, http.StatusNotFound, "NOT_FOUND", "Mailbox not found")
		return
	}

	// The mailbox is gone, so the rest is finished even if the caller hangs up.
	slowAnswer(w)
	ctx := context.WithoutCancel(r.Context())

	// Purge the on-disk Maildir so a delete is a complete erasure (P5-H1).
	// The DB row is gone, but mail content + sieve under
	// /var/vectis/mail/{domain}/{local_part} would otherwise survive.
	maildirPurged := false
	var contacts webmail.Removal
	webmailNote := ""
	if domain, derr := s.domains.GetByID(ctx, mb.DomainID); derr == nil && domain != nil {
		// A row from before validLocalPart can still hold an unsafe name. Its
		// path may be someone else's mail, so leave the disk alone.
		if _, safe := maildir.UserDir(mailRoot, domain.Name, mb.LocalPart); !safe {
			s.logger.Error("maildir purge refused: unsafe path", "mailbox_id", mailboxID, "local_part", mb.LocalPart)
		} else if _, rmErr := maildir.Remove(mailRoot, domain.Name, mb.LocalPart); rmErr != nil {
			s.logger.Warn("maildir purge failed after mailbox delete", "mailbox_id", mailboxID, "error", rmErr)
		} else {
			maildirPurged = true
		}
		// The next mailbox with this address must not get the contacts either.
		var werr error
		if contacts, werr = s.webmail.Remove(ctx, mb.LocalPart+"@"+domain.Name); werr != nil {
			s.logger.Error("webmail data not deleted after mailbox delete", "mailbox_id", mailboxID, "error", werr)
			webmailNote = "The webmail contacts and settings of this mailbox are still there. If the address is used again, Vectis asks what to do with them."
		} else if contacts.Cause != nil {
			s.logger.Warn("webmail data will be deleted later", "mailbox_id", mailboxID, "cause", contacts.Cause)
		}
	} else {
		s.logger.Warn("maildir purge skipped: domain lookup failed", "domain_id", mb.DomainID, "error", derr)
	}

	adminID := getAdminID(ctx)
	ip := clientIP(r)
	s.audit.Log(ctx, &adminID, "mailbox.delete", "mailbox", &mailboxID,
		map[string]any{"maildir_purged": maildirPurged, "webmail_removed": contacts.Found, "webmail_pending": contacts.Later}, &ip)

	msg := map[string]string{"message": "Mailbox deleted"}
	if note := cmp.Or(webmailNote, contacts.Note()); note != "" {
		msg["warning"] = note
	}
	respond(w, r, http.StatusOK, msg)
}

// deliverWelcomeEmail writes a welcome message directly into the Maildir/new/
// directory so the user sees it on first login.
func (s *Server) deliverWelcomeEmail(maildirBase, email, domainName string) error {
	now := time.Now().UTC()
	msgID := randHex(16) + "@" + s.hostname

	body := fmt.Sprintf(`From: "Vectis Mail" <postmaster@%s>
To: <%s>
Subject: Welcome to your new mailbox
Date: %s
Message-ID: <%s>
MIME-Version: 1.0
Content-Type: text/plain; charset=UTF-8

Welcome to your new mailbox on %s!

Your account has been created and is ready to use.

=== Connection Details ===

Email Address : %s

IMAP (incoming mail):
  Server : %s
  Port   : 993
  Security: SSL/TLS

SMTP (outgoing mail):
  Server : %s
  Port   : 587
  Security: STARTTLS

Username: %s
Password: the password set by your administrator

Webmail: https://%s/webmail/

If you have any questions, contact your mail administrator.
`,
		domainName,
		email,
		now.Format(time.RFC1123Z),
		msgID,
		s.hostname,
		email,
		s.hostname,
		s.hostname,
		email,
		s.hostname,
	)

	filename := fmt.Sprintf("%d.%s.%s", now.UnixNano(), randHex(16), s.hostname)
	path := filepath.Join(maildirBase, "new", filename)

	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		return fmt.Errorf("write welcome email: %w", err)
	}
	// Ensure vmail ownership.
	os.Chown(path, 5000, 5000)
	return nil
}

func randHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}
