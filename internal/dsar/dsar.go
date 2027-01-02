// Package dsar implements GDPR data-subject access (Art.15) and erasure
// (Art.17) for a single mail subject. It is Enterprise-gated and super-admin
// only at the API/CLI boundary.
//
// Export assembles a signed-by-the-operator zip: the subject's full message
// bodies (read straight from the Maildir the api container mounts RW) plus an
// account.json carrying the Art.15 metadata record. Erasure hard-deletes the
// live mailbox, its on-disk mail and filter rules, its message metadata and its
// aliases, then writes a minimal erasure_tombstone so a later backup restore can
// re-apply the erasure (the EDPB Feb-2026 top finding: erasure must survive a
// restore). The address can be given to somebody else after that. Erasure
// deliberately does NOT touch the audit trail or billing records — Art.17(3)
// exemptions — and it never edits backups (ICO "beyond use + overwrite on
// schedule").
package dsar

import (
	"archive/zip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/Veltara-Works/vectis/internal/maildir"
	"github.com/Veltara-Works/vectis/internal/orchestrator"
	"github.com/Veltara-Works/vectis/internal/repository"
	"github.com/Veltara-Works/vectis/internal/webmail"
)

// ErrSubjectNotFound is returned when no mailbox exists for the requested
// subject. Erasure and export are mailbox-centric: the data subject is the
// mailbox owner. (An operator admin account that merely shares the address is
// not auto-erased — see Erase.)
var ErrSubjectNotFound = errors.New("dsar: no mailbox found for subject")

// ErrWebmailUnavailable is returned by Export if the webmail doesn't answer.
var ErrWebmailUnavailable = errors.New("the webmail doesn't answer")

// FormatVersion is stamped into account.json so downstream tooling can detect
// the export schema.
const FormatVersion = "1.0"

// Service performs DSAR export and erasure. It is cheap to construct (a bag of
// repo pointers) so handlers/CLI can build one per call.
type Service struct {
	domains    *repository.DomainRepo
	mailboxes  *repository.MailboxRepo
	aliases    *repository.AliasRepo
	admins     *repository.AdminRepo
	messages   *repository.MessageRepo
	audit      *repository.AuditRepo
	tombstones *repository.ErasureTombstoneRepo
	mailRoot   string // base of the Maildir tree, e.g. /var/vectis/mail
	logger     *slog.Logger

	// Webmail is the webmail contacts, signatures and settings. nil: there are none.
	Webmail *webmail.Accounts
}

// NewService builds a DSAR service. mailRoot is the on-disk base of the Maildir
// tree (see MailRootFromLocation).
func NewService(domains *repository.DomainRepo, mailboxes *repository.MailboxRepo,
	aliases *repository.AliasRepo, admins *repository.AdminRepo, messages *repository.MessageRepo,
	audit *repository.AuditRepo, tombstones *repository.ErasureTombstoneRepo,
	mailRoot string, logger *slog.Logger) *Service {
	if mailRoot == "" {
		mailRoot = "/var/vectis/mail"
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &Service{
		domains: domains, mailboxes: mailboxes, aliases: aliases, admins: admins,
		messages: messages, audit: audit, tombstones: tombstones,
		mailRoot: mailRoot, logger: logger,
	}
}

// MailRootFromLocation extracts the Maildir base directory from a Dovecot
// mail_location string such as "maildir:/var/vectis/mail/%d/%n/Maildir". It
// returns the path up to the first template token; on anything unexpected it
// falls back to the shipped default so callers always get a usable root.
func MailRootFromLocation(loc string) string {
	const def = "/var/vectis/mail"
	if loc == "" {
		return def
	}
	// Drop a leading driver prefix ("maildir:").
	if i := strings.IndexByte(loc, ':'); i >= 0 && !strings.HasPrefix(loc, "/") {
		loc = loc[i+1:]
	}
	// Cut at the first template token (%d / %n / %u).
	if i := strings.IndexByte(loc, '%'); i >= 0 {
		loc = loc[:i]
	}
	loc = strings.TrimRight(loc, "/")
	if loc == "" || !strings.HasPrefix(loc, "/") {
		return def
	}
	return loc
}

// splitSubject splits a subject email into (localPart, domain). The domain is
// lower-cased to match how domains are stored; the local part is preserved.
func splitSubject(email string) (local, domain string, ok bool) {
	at := strings.LastIndexByte(email, '@')
	if at <= 0 || at == len(email)-1 {
		return "", "", false
	}
	return email[:at], strings.ToLower(email[at+1:]), true
}

// resolved holds the live rows a subject email maps to.
type resolved struct {
	email     string
	localPart string
	domain    *repository.Domain  // nil if the domain row is gone
	mailbox   *repository.Mailbox // nil if no mailbox
	admin     *repository.Admin   // nil if no admin shares the address
}

func (s *Service) resolve(ctx context.Context, email string) (*resolved, error) {
	local, domainName, ok := splitSubject(email)
	if !ok {
		return nil, fmt.Errorf("dsar: %q is not a valid email address", email)
	}
	r := &resolved{email: email, localPart: local}

	domain, err := s.domains.GetByName(ctx, domainName)
	if err != nil {
		return nil, fmt.Errorf("resolve domain: %w", err)
	}
	r.domain = domain
	if domain != nil {
		mb, err := s.mailboxes.GetByEmail(ctx, domain.ID, local)
		if err != nil {
			return nil, fmt.Errorf("resolve mailbox: %w", err)
		}
		if mb == nil {
			// Exact match missed — retry case-insensitively so a mailbox
			// provisioned with a mixed-case local part (John.Doe) still resolves
			// for a DSAR issued against the canonical john.doe (audit U-1 / G-M1).
			// Without this the erase/export gate below 404s and nothing happens.
			mb, err = s.mailboxes.GetByEmailFold(ctx, domain.ID, local)
			if err != nil {
				return nil, fmt.Errorf("resolve mailbox (fold): %w", err)
			}
		}
		r.mailbox = mb
		if mb != nil {
			// Anchor the local part to the mailbox's STORED case so the maildir
			// path (mailRoot/domain/local_part/Maildir) and alias-source matching
			// target the real on-disk/DB values, not the canonicalized request.
			r.localPart = mb.LocalPart
		}
	}
	admin, err := s.admins.GetByEmail(ctx, email)
	if err != nil {
		return nil, fmt.Errorf("resolve admin: %w", err)
	}
	r.admin = admin
	return r, nil
}

// maildirPath returns the absolute Maildir path for a resolved subject, or ""
// when the domain row is unknown or a path component isn't a safe segment.
//
// The domain name and local part become path components here; a crafted value
// containing "/" or ".." could otherwise escape mailRoot. This is super-admin-gated
// so the exposure is low, but reject any component that isn't a plain segment
// (G-L2). Returning "" is the safe failure: the export skips the maildir step on an
// empty path (same as the domain-unknown case).
func (s *Service) maildirPath(r *resolved) string {
	if r.domain == nil {
		return ""
	}
	dir, ok := maildir.UserDir(s.mailRoot, r.domain.Name, r.localPart)
	if !ok {
		return ""
	}
	return filepath.Join(dir, "Maildir")
}

// removeUserDir deletes the folder with a resolved subject's Maildir and filter
// rules, and reports whether there was one.
func (s *Service) removeUserDir(r *resolved) (bool, error) {
	if r.domain == nil {
		return false, nil
	}
	return maildir.Remove(s.mailRoot, r.domain.Name, r.localPart)
}

// ---------------------------------------------------------------------------
// Export (Art.15)
// ---------------------------------------------------------------------------

// ExportSummary reports what an export produced.
type ExportSummary struct {
	SubjectEmail    string `json:"subject_email"`
	Messages        int    `json:"messages"`
	MailFiles       int    `json:"mail_files"`
	Aliases         int    `json:"aliases"`
	Bytes           int64  `json:"bytes"`
	Filters         int    `json:"filters"`                     // mail filter scripts
	Webmail         bool   `json:"webmail"`                     // webmail.json is in the export
	WebmailOff      bool   `json:"webmail_off,omitempty"`       // webmail data may exist that can't be read now
	WebmailTooLarge bool   `json:"webmail_too_large,omitempty"` // it is not in the export
}

// SubjectHasMailbox reports whether a live mailbox exists for subject. Handlers
// call it before setting download headers so a missing subject yields a clean
// 404 instead of a half-streamed zip. Returns the validation error for a
// malformed address.
func (s *Service) SubjectHasMailbox(ctx context.Context, subject string) (bool, error) {
	r, err := s.resolve(ctx, subject)
	if err != nil {
		return false, err
	}
	return r.mailbox != nil, nil
}

// Export writes a DSAR access package (zip) for subject to w. The zip contains
// account.json (Art.15 metadata), webmail.json (contacts, signatures and settings of the
// webmail, if there are any), the mail filter rules under filters/ and the subject's raw
// message files under messages/.
// Returns ErrSubjectNotFound if the subject has no mailbox, and ErrWebmailUnavailable,
// before anything is written, if the webmail doesn't answer.
// requestedBy is the super-admin's UUID (API) or nil (operator CLI).
func (s *Service) Export(ctx context.Context, subject string, requestedBy *string, w io.Writer) (ExportSummary, error) {
	var sum ExportSummary
	r, err := s.resolve(ctx, subject)
	if err != nil {
		return sum, err
	}
	if r.mailbox == nil {
		return sum, ErrSubjectNotFound
	}
	sum.SubjectEmail = subject

	msgs, err := s.messages.ListBySubject(ctx, r.mailbox.ID, subject)
	if err != nil {
		return sum, err
	}
	aliases, err := s.aliases.ListBySubject(ctx, r.domain.ID, r.localPart, subject)
	if err != nil {
		return sum, err
	}

	// Before anything is written: an export without this part must not look complete.
	var contacts orchestrator.WebmailAccount
	if s.Webmail != nil {
		if contacts, err = s.Webmail.Export(ctx, r.localPart+"@"+domainOf(r)); err != nil {
			return sum, fmt.Errorf("%w: %w", ErrWebmailUnavailable, err)
		}
	}

	// Only closed at the end: closing it after an error would make a valid zip with a part missing.
	zw := zip.NewWriter(w)

	account := s.buildAccount(r, msgs, aliases)
	if notes, ok := account["notes"].([]string); ok {
		switch {
		case contacts.Data != nil:
			account["notes"] = append(notes, "The webmail contacts, signatures, saved replies and settings of this subject are in webmail.json.")
		case contacts.TooLarge:
			account["notes"] = append(notes, "NOT INCLUDED: the webmail contacts, signatures, saved replies and settings of this subject, because they are too large (more than 16 MB). The contacts can be exported in the webmail itself (Contacts, Export).")
		case contacts.Off:
			account["notes"] = append(notes, "Webmail is switched off on this server. If the subject used it before, its database still has contacts and settings that are not in this export.")
		}
	}
	if dir := s.maildirPath(r); dir != "" {
		n, active, err := addFilters(zw, filepath.Dir(dir))
		if err != nil {
			return sum, err
		}
		sum.Filters = n
		if n > 0 {
			account["mail_filters"] = map[string]any{"files": n, "active": active}
		}
	}
	if err := writeJSONEntry(zw, "account.json", account); err != nil {
		return sum, err
	}

	if contacts.Data != nil {
		if err := writeJSONEntry(zw, "webmail.json", contacts.Data); err != nil {
			return sum, err
		}
	}

	mailFiles, mailBytes, err := s.addMaildir(zw, s.maildirPath(r))
	if err != nil {
		return sum, err
	}

	if err := zw.Close(); err != nil {
		return sum, fmt.Errorf("finalize export zip: %w", err)
	}

	sum.Messages = len(msgs)
	sum.Aliases = len(aliases)
	sum.MailFiles = mailFiles
	sum.Bytes = mailBytes
	sum.Webmail = contacts.Data != nil
	sum.WebmailOff = contacts.Off
	sum.WebmailTooLarge = contacts.TooLarge

	// Record the access request itself against the requesting actor (a valid
	// admin UUID from the API, or nil for an operator CLI run — never a sentinel
	// string, which would fail the audit_log.admin_id UUID FK).
	if s.audit != nil {
		if err := s.audit.Log(ctx, requestedBy, "dsar.export", "data_subject", nil, map[string]any{
			"subject": subject, "messages": sum.Messages, "mail_files": sum.MailFiles, "aliases": sum.Aliases, "filters": sum.Filters, "webmail": sum.Webmail, "webmail_too_large": sum.WebmailTooLarge,
		}, nil); err != nil {
			s.logger.Warn("dsar: failed to audit export", "error", err)
		}
	}
	return sum, nil
}

// buildAccount assembles the Art.15 metadata record.
func (s *Service) buildAccount(r *resolved, msgs []repository.Message, aliases []repository.Alias) map[string]any {
	identity := map[string]any{
		"mailbox": map[string]any{
			"id":           r.mailbox.ID,
			"email":        r.email,
			"local_part":   r.mailbox.LocalPart,
			"display_name": r.mailbox.DisplayName,
			"quota_mb":     r.mailbox.QuotaMB,
			"active":       r.mailbox.Active,
			"created_at":   r.mailbox.CreatedAt,
		},
	}
	// An admin account that shares the address is also the subject's personal
	// data — include the identity fields (never the password hash / TOTP /
	// federated subject identifiers).
	if r.admin != nil {
		identity["admin_account"] = map[string]any{
			"id":            r.admin.ID,
			"email":         r.admin.Email,
			"role":          r.admin.Role,
			"oidc_provider": r.admin.OIDCProvider,
			"saml_provider": r.admin.SAMLProvider,
			"created_at":    r.admin.CreatedAt,
			"last_login_at": r.admin.LastLoginAt,
		}
	}

	exportMsgs := make([]map[string]any, 0, len(msgs))
	for _, m := range msgs {
		exportMsgs = append(exportMsgs, map[string]any{
			"id":          m.ID,
			"message_id":  m.MessageID,
			"direction":   m.Direction,
			"sender":      m.Sender,
			"recipients":  m.Recipients,
			"subject":     m.Subject,
			"size_bytes":  m.SizeBytes,
			"status":      m.Status,
			"spam_score":  m.SpamScore,
			"spam_action": m.SpamAction,
			"created_at":  m.CreatedAt,
		})
	}

	exportAliases := make([]map[string]any, 0, len(aliases))
	for _, a := range aliases {
		exportAliases = append(exportAliases, map[string]any{
			"id":                a.ID,
			"source_local_part": a.SourceLocalPart,
			"destination":       a.Destination,
			"active":            a.Active,
			"created_at":        a.CreatedAt,
		})
	}

	return map[string]any{
		"export": map[string]any{
			"format_version": FormatVersion,
			"subject_email":  r.email,
			"generated_by":   "Vectis Mail Server",
			"article":        "GDPR Article 15 — Right of access",
		},
		"disclosure":       disclosure(),
		"identity":         identity,
		"message_metadata": exportMsgs,
		"aliases":          exportAliases,
		"counts": map[string]any{
			"message_metadata": len(exportMsgs),
			"aliases":          len(exportAliases),
		},
		"notes": []string{
			"Full message bodies for this subject are included as raw RFC 5322 files under messages/.",
			"Mail filter rules, if there are any, are included as Sieve scripts under filters/. mail_filters.active is the one in use.",
			"Engagement tracking events are excluded: their IP/user-agent rows are personal data of the message recipients, not of this subject.",
			"Password hashes, TOTP secrets and federated subject identifiers are withheld as they are credentials, not subject-access data.",
		},
	}
}

// disclosure is the static Art.15(1) processing disclosure for a self-hosted
// Vectis install. The operator is the controller; this describes what the
// software processes so the operator can hand it to the data subject.
func disclosure() map[string]any {
	return map[string]any{
		"controller":  "The operator of this Vectis Mail installation (self-hosted).",
		"purposes":    "Operating an email service: message transport, delivery, storage, spam filtering and deliverability.",
		"legal_basis": "Determined by the operator (controller); typically contract or legitimate interest for running the mailbox.",
		"categories": []string{
			"Account identity (email address, display name, role)",
			"Message metadata (sender, recipients, subject, size, status, timestamps)",
			"Message content (the mailbox's stored mail)",
			"Aliases that forward to or from the subject",
			"Mail filter rules",
			"Webmail data (contacts, signatures, saved replies and settings)",
		},
		"recipients": "Message recipients and their mail providers; spam/deliverability services configured by the operator.",
		"retention":  "Governed by the operator's retention configuration (see the data-retention sweeper) and the mailbox's own lifecycle.",
		"rights":     "Access, rectification, erasure, restriction, portability and objection, exercised against the operator (controller).",
		"source":     "Provided by the subject or generated by their use of the mail service.",
	}
}

// addMaildir writes every stored message into the zip: the inbox under
// messages/cur and messages/new, each other folder under messages/<folder>/. Folders
// are the Maildir's subfolders with a dot, such as .Sent or .Archive.2026. A missing
// maildir (a mailbox that never got mail) is fine.
func (s *Service) addMaildir(zw *zip.Writer, maildir string) (files int, bytes int64, err error) {
	if maildir == "" {
		return 0, 0, nil
	}
	x := &mailExport{zw: zw, names: map[string]bool{}, seen: map[mailFile]bool{}}
	// The mailbox stays in use, and a message can move from a folder that is still to
	// be read to one that was read already. So look again until there is nothing new.
	for again := 0; again < 5; again++ {
		before := x.files
		if err := x.addFolders(maildir, again > 0); err != nil || x.files == before {
			return x.files, x.bytes, err
		}
	}
	return x.files, x.bytes, nil
}

// addFilters writes the subject's mail filter rules into the zip under filters/, and
// returns how many there are and the name of the one in use. userDir is the folder
// with the Maildir; Dovecot keeps the rules next to it in sieve/, and the link
// .dovecot.sieve points to the one in use. active is empty if none is in use, or if the
// link leads to a file that isn't among the subject's rules and so isn't in the zip.
func addFilters(zw *zip.Writer, userDir string) (files int, active string, err error) {
	entries, err := os.ReadDir(filepath.Join(userDir, "sieve"))
	if err != nil && !os.IsNotExist(err) {
		return 0, "", fmt.Errorf("read mail filter rules: %w", err)
	}
	added := map[string]bool{}
	add := func(name, zipAs string) error {
		f, err := os.Open(filepath.Join(userDir, name))
		if os.IsNotExist(err) {
			return nil // deleted since the export began
		}
		if err != nil {
			return fmt.Errorf("open mail filter rules: %w", err)
		}
		defer f.Close()
		if _, err := copyFileToZip(zw, f, "filters/"+zipAs); err != nil {
			return err
		}
		files++
		added[zipAs] = true
		return nil
	}
	for _, e := range entries {
		if !e.Type().IsRegular() || !strings.HasSuffix(e.Name(), ".sieve") {
			continue
		}
		if err := add(filepath.Join("sieve", e.Name()), zipName(e.Name())); err != nil {
			return files, "", err
		}
	}
	const inUse = ".dovecot.sieve"
	info, err := os.Lstat(filepath.Join(userDir, inUse))
	switch {
	case os.IsNotExist(err):
		return files, "", nil
	case err != nil:
		return files, "", fmt.Errorf("read mail filter rules: %w", err)
	case info.Mode().IsRegular(): // written by hand, not by a mail program
		// In a folder of its own, because sieve/ can have a dovecot.sieve too.
		const zipAs = "in-use/dovecot.sieve"
		if err := add(inUse, zipAs); err != nil {
			return files, "", err
		}
		return files, zipAs, nil
	case info.Mode()&os.ModeSymlink == 0:
		return files, "", nil
	}
	target, err := os.Readlink(filepath.Join(userDir, inUse))
	if err != nil {
		return files, "", fmt.Errorf("read mail filter rules: %w", err)
	}
	active = zipName(filepath.Base(target))
	if filepath.Base(filepath.Dir(target)) != "sieve" || !added[active] {
		active = ""
	}
	return files, active, nil
}

// mailFile identifies a message whatever its name is: Dovecot moves and copies
// messages to other folders as links to the same file.
type mailFile struct {
	dev, ino uint64
	mtime    int64
}

type mailExport struct {
	zw    *zip.Writer
	names map[string]bool   // folder and the part of the file name that never changes
	seen  map[mailFile]bool // what is in the zip
	files int
	bytes int64
}

func (x *mailExport) addFolders(maildir string, again bool) error {
	entries, err := os.ReadDir(maildir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("read maildir: %w", err)
	}
	folders := []string{""}
	for _, e := range entries {
		if e.IsDir() && strings.Trim(e.Name(), ".") != "" && e.Name()[0] == '.' {
			folders = append(folders, e.Name())
		}
	}
	for _, folder := range folders {
		if err := x.addFolder(maildir, folder, again); err != nil {
			return err
		}
	}
	return nil
}

// addFolder writes the messages of one folder into the zip. Reading a message moves it
// from new to cur, and marking it renames it there. So new comes first, and a file that
// is gone is looked for under its new name. again: only what isn't in the zip at all yet.
func (x *mailExport) addFolder(maildir, folder string, again bool) error {
	dir := filepath.Join(maildir, folder)
	for _, sub := range []string{"new", "cur"} {
		entries, err := os.ReadDir(filepath.Join(dir, sub))
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return fmt.Errorf("read mail folder: %w", err)
		}
		for _, e := range entries {
			base, _, _ := strings.Cut(e.Name(), ":")
			if e.IsDir() || x.names[folder+"/"+base] {
				continue
			}
			if err := x.addMail(dir, folder, sub, e.Name(), again); err != nil {
				return err
			}
		}
	}
	return nil
}

func (x *mailExport) addMail(dir, folder, sub, name string, again bool) error {
	f, err := openMail(dir, sub, name)
	if os.IsNotExist(err) {
		return nil // deleted, or moved to another folder, where the next round finds it
	}
	if err != nil {
		return fmt.Errorf("open mail file: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("open mail file: %w", err)
	}
	var id mailFile
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		id = mailFile{dev: uint64(st.Dev), ino: st.Ino, mtime: info.ModTime().UnixNano()}
	}
	if !again || !x.seen[id] {
		n, err := copyFileToZip(x.zw, f, path.Join("messages", zipName(strings.TrimLeft(folder, ".")), sub, zipName(name)+".eml"))
		if err != nil {
			return err
		}
		x.files++
		x.bytes += n
	}
	x.seen[id] = true
	base, _, _ := strings.Cut(name, ":")
	x.names[folder+"/"+base] = true
	return nil
}

// zipName makes one part of a path in the zip harmless. People choose the names of their
// folders, and some programs take a backslash for a separator when they unpack.
func zipName(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '/' || r == '\\' || unicode.IsControl(r) {
			return '_'
		}
		return r
	}, s)
}

func openMail(dir, sub, name string) (*os.File, error) {
	f, err := os.Open(filepath.Join(dir, sub, name))
	for try := 0; os.IsNotExist(err) && try < 3; try++ {
		base, _, _ := strings.Cut(name, ":")
		entries, derr := os.ReadDir(filepath.Join(dir, "cur"))
		if derr != nil {
			return nil, derr
		}
		i := slices.IndexFunc(entries, func(e os.DirEntry) bool { b, _, _ := strings.Cut(e.Name(), ":"); return b == base })
		if i < 0 {
			break
		}
		f, err = os.Open(filepath.Join(dir, "cur", entries[i].Name()))
	}
	return f, err
}

func copyFileToZip(zw *zip.Writer, f *os.File, zipName string) (int64, error) {
	w, err := zw.Create(zipName)
	if err != nil {
		return 0, fmt.Errorf("create zip entry: %w", err)
	}
	n, err := io.Copy(w, f)
	if err != nil {
		return n, fmt.Errorf("copy mail file into zip: %w", err)
	}
	return n, nil
}

func writeJSONEntry(zw *zip.Writer, name string, v any) error {
	w, err := zw.Create(name)
	if err != nil {
		return fmt.Errorf("create %s: %w", name, err)
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return fmt.Errorf("encode %s: %w", name, err)
	}
	return nil
}

// ---------------------------------------------------------------------------
// Erasure (Art.17)
// ---------------------------------------------------------------------------

// EraseResult reports what an erasure removed.
type EraseResult struct {
	SubjectEmail    string `json:"subject_email"`
	MessageMetadata int64  `json:"message_metadata_deleted"`
	Aliases         int64  `json:"aliases_deleted"`
	MailboxDeleted  bool   `json:"mailbox_deleted"`
	MaildirRemoved  bool   `json:"maildir_removed"`
	WebmailRemoved  bool   `json:"webmail_removed"`        // contacts, signature and settings
	WebmailPending  bool   `json:"webmail_pending"`        // the same, deleted as soon as the webmail can be reached
	AdminRetained   bool   `json:"admin_account_retained"` // a same-address operator account was left in place
	TombstoneID     string `json:"tombstone_id"`
}

// Erase hard-deletes a subject's live personal data and records a tombstone so
// the erasure survives a backup restore. erasedBy is the super-admin's UUID
// (API) or nil (operator CLI). Returns ErrSubjectNotFound if no mailbox exists.
//
// Scope: mailbox, its on-disk mail and filter rules, its webmail contacts and settings, its
// message metadata and its aliases. A
// separate admin/operator account that happens to share the address is NOT
// auto-deleted (that could lock the operator out of their own install); it is
// reported via AdminRetained for manual review. The audit trail and billing
// records are retained under Art.17(3).
func (s *Service) Erase(ctx context.Context, subject string, erasedBy *string) (EraseResult, error) {
	var res EraseResult
	r, err := s.resolve(ctx, subject)
	if err != nil {
		return res, err
	}
	if r.mailbox == nil {
		return res, ErrSubjectNotFound
	}
	res.SubjectEmail = subject
	res.AdminRetained = r.admin != nil

	// First on the list: a repeated erasure no longer finds the mailbox.
	if s.Webmail != nil {
		if err := s.Webmail.OrderErasure(ctx, r.localPart+"@"+domainOf(r)); err != nil {
			return res, err
		}
	}

	// Everything goes, even if a wrong clock has given it a date in the future.
	counts, err := s.purge(ctx, r, time.Now().AddDate(100, 0, 0))
	if err != nil {
		return res, err
	}
	res.MessageMetadata = counts.messages
	res.Aliases = counts.aliases
	res.MailboxDeleted = counts.mailboxDeleted
	res.MaildirRemoved = counts.maildirRemoved

	tomb, err := s.tombstones.Upsert(ctx, subject, strings.ToLower(domainOf(r)), r.localPart, erasedBy)
	if err != nil {
		return res, err
	}
	res.TombstoneID = tomb.ID

	// After the mailbox, so that nobody can sign in to the webmail again in between.
	if s.Webmail != nil {
		removal, err := s.Webmail.Erase(ctx, r.localPart+"@"+domainOf(r))
		if err != nil {
			return res, fmt.Errorf("remove the webmail contacts and settings: %w", err)
		}
		res.WebmailRemoved, res.WebmailPending = removal.Found, removal.Later
		if removal.Later {
			s.logger.Warn("dsar: the webmail contacts and settings will be deleted as soon as the webmail can be reached",
				"subject", subject, "switched_off", removal.Off, "cause", removal.Cause)
		}
	}

	if s.audit != nil {
		if err := s.audit.Log(ctx, erasedBy, "dsar.erase", "data_subject", nil, map[string]any{
			"subject":                  subject,
			"message_metadata_deleted": res.MessageMetadata,
			"aliases_deleted":          res.Aliases,
			"mailbox_deleted":          res.MailboxDeleted,
			"maildir_removed":          res.MaildirRemoved,
			"webmail_removed":          res.WebmailRemoved,
			"webmail_pending":          res.WebmailPending,
			"admin_account_retained":   res.AdminRetained,
			"tombstone_id":             res.TombstoneID,
		}, nil); err != nil {
			s.logger.Warn("dsar: failed to audit erasure", "error", err)
		}
	}
	s.logger.Info("dsar: erased subject",
		"subject", subject, "messages", res.MessageMetadata, "aliases", res.Aliases,
		"mailbox_deleted", res.MailboxDeleted, "maildir_removed", res.MaildirRemoved,
		"admin_retained", res.AdminRetained)
	return res, nil
}

func domainOf(r *resolved) string {
	if r.domain != nil {
		return r.domain.Name
	}
	_, d, _ := splitSubject(r.email)
	return d
}

type purgeCounts struct {
	messages       int64
	aliases        int64
	mailboxDeleted bool
	maildirRemoved bool
}

// purge removes the live personal data for a resolved subject that is from before
// upTo. What is newer belongs to whoever has the address now, so a mailbox that was
// created later stays, with everything in it. It is shared by Erase and the tombstone
// reconciler, and is safe to run when some rows are already gone (idempotent).
// Message metadata is deleted BEFORE the mailbox so the mailbox_id link is still
// intact for the inbound filter.
func (s *Service) purge(ctx context.Context, r *resolved, upTo time.Time) (purgeCounts, error) {
	var c purgeCounts

	mailboxID := ""
	if r.mailbox != nil {
		mailboxID = r.mailbox.ID
	}
	n, err := s.messages.DeleteBySubject(ctx, mailboxID, r.email, upTo)
	if err != nil {
		return c, err
	}
	c.messages = n

	domainID := ""
	if r.domain != nil {
		domainID = r.domain.ID
	}
	na, err := s.aliases.DeleteBySubject(ctx, domainID, r.localPart, r.email, upTo)
	if err != nil {
		return c, err
	}
	c.aliases = na

	if r.mailbox != nil && r.mailbox.CreatedAt.After(upTo) {
		return c, nil
	}
	if c.maildirRemoved, err = s.removeUserDir(r); err != nil {
		return c, fmt.Errorf("remove the mail and filter rules: %w", err)
	}

	if r.mailbox != nil {
		deleted, err := s.mailboxes.Delete(ctx, r.mailbox.ID)
		if err != nil {
			return c, err
		}
		c.mailboxDeleted = deleted
	}
	return c, nil
}

// ---------------------------------------------------------------------------
// Tombstone reconciliation (restore survival)
// ---------------------------------------------------------------------------

// ReconcileSummary reports a reconcile pass.
type ReconcileSummary struct {
	Tombstones     int   `json:"tombstones"`
	Resurrected    int   `json:"resurrected_subjects"`
	MessagesPurged int64 `json:"message_metadata_purged"`
	AliasesPurged  int64 `json:"aliases_purged"`
	MaildirsPurged int   `json:"maildirs_purged"`
}

// ReconcileTombstones re-applies every recorded erasure against current live
// data from before it. Run on startup (a restore that resurrected an erased subject
// is undone the moment the server comes back) and available on demand. It is
// idempotent: on a healthy system every tombstone re-purges nothing.
func (s *Service) ReconcileTombstones(ctx context.Context) (ReconcileSummary, error) {
	var sum ReconcileSummary
	tombs, err := s.tombstones.List(ctx)
	if err != nil {
		return sum, err
	}
	sum.Tombstones = len(tombs)

	for i := range tombs {
		t := tombs[i]
		r, err := s.resolve(ctx, t.SubjectEmail)
		if err != nil {
			s.logger.Warn("dsar: reconcile resolve failed", "subject", t.SubjectEmail, "error", err)
			continue
		}
		c, err := s.purge(ctx, r, t.ErasedAt)
		if err != nil {
			s.logger.Error("dsar: reconcile purge failed", "subject", t.SubjectEmail, "error", err)
			continue
		}
		// The restored database may not know any more that this was still to be done.
		if c.mailboxDeleted && s.Webmail != nil {
			if _, err := s.Webmail.Erase(ctx, r.localPart+"@"+domainOf(r)); err != nil {
				s.logger.Error("dsar: reconcile webmail data failed", "subject", t.SubjectEmail, "error", err)
			}
		}
		resurrected := c.messages > 0 || c.aliases > 0 || c.mailboxDeleted || c.maildirRemoved
		if resurrected {
			sum.Resurrected++
			sum.MessagesPurged += c.messages
			sum.AliasesPurged += c.aliases
			if c.maildirRemoved {
				sum.MaildirsPurged++
			}
			s.logger.Warn("dsar: re-applied erasure after data resurfaced (likely a restore)",
				"subject", t.SubjectEmail, "messages", c.messages, "aliases", c.aliases,
				"mailbox_deleted", c.mailboxDeleted, "maildir_removed", c.maildirRemoved)
			if s.audit != nil {
				if err := s.audit.Log(ctx, nil, "dsar.reconcile", "data_subject", nil, map[string]any{
					"subject":                 t.SubjectEmail,
					"message_metadata_purged": c.messages,
					"aliases_purged":          c.aliases,
					"mailbox_deleted":         c.mailboxDeleted,
					"maildir_removed":         c.maildirRemoved,
				}, nil); err != nil {
					s.logger.Warn("dsar: failed to audit reconcile", "error", err)
				}
			}
		}
		if err := s.tombstones.MarkReconciled(ctx, t.ID); err != nil {
			s.logger.Warn("dsar: failed to mark tombstone reconciled", "subject", t.SubjectEmail, "error", err)
		}
	}

	if sum.Resurrected > 0 {
		s.logger.Info("dsar: tombstone reconcile re-applied erasures",
			"tombstones", sum.Tombstones, "resurrected", sum.Resurrected,
			"messages_purged", sum.MessagesPurged, "maildirs_purged", sum.MaildirsPurged)
	}
	return sum, nil
}

// ListErasures returns the recorded erasure tombstones (the suppression list).
func (s *Service) ListErasures(ctx context.Context) ([]repository.ErasureTombstone, error) {
	return s.tombstones.List(ctx)
}

// ExportFilename returns a safe download filename for a subject's export zip.
func ExportFilename(subject string, now time.Time) string {
	safe := strings.Map(func(rn rune) rune {
		switch {
		case rn >= 'a' && rn <= 'z', rn >= 'A' && rn <= 'Z', rn >= '0' && rn <= '9', rn == '-', rn == '.':
			return rn
		default:
			return '_'
		}
	}, subject)
	return fmt.Sprintf("vectis-dsar-%s-%s.zip", safe, now.UTC().Format("20060102"))
}
