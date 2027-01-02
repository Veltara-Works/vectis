package api

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/Veltara-Works/vectis/internal/maildir"
	"github.com/Veltara-Works/vectis/internal/repository"
)

// mailboxGetsItsMail refuses a mailbox whose mail would all go to an alias with the
// same address. On false, the answer has been written.
func (s *Server) mailboxGetsItsMail(w http.ResponseWriter, r *http.Request, domain *repository.Domain, localPart string) bool {
	alias, err := s.aliases.TakingMailOf(r.Context(), domain, localPart)
	if err != nil {
		s.logger.Error("look for an alias with the mailbox's address failed", "error", err)
		respondError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to check the aliases")
		return false
	}
	if alias != nil {
		respondError(w, r, http.StatusConflict, "ALIAS_EXISTS", mailboxWithoutMailMsg(localPart+"@"+domain.Name))
		return false
	}
	return true
}

// What to do with the data an earlier mailbox with the same address left behind.
const (
	existingMailKeep   = "keep"
	existingMailDelete = "delete"
)

// oldMailDecided makes sure that a new mailbox doesn't show somebody the mail of
// whoever had the address before or their webmail contacts, or keep their forwarding
// rules: if there is any, the caller has to say what happens to it. On false, the answer has been written.
// Call it last before creating the mailbox, because it may delete.
func (s *Server) oldMailDecided(w http.ResponseWriter, r *http.Request, domain *repository.Domain, localPart, decision string) bool {
	address := localPart + "@" + domain.Name
	failed := func(err error) bool {
		s.logger.Error("look for the data of an earlier mailbox failed", "error", err)
		respondError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to check for the data of an earlier mailbox")
		return false
	}
	unavailable := func(err error) bool {
		s.logger.Error("look for webmail data of an earlier mailbox failed", "error", err)
		respondError(w, r, http.StatusServiceUnavailable, "WEBMAIL_UNAVAILABLE", webmailUnavailableMsg(address)+
			" Try again in a minute, or send existing_mail: \"keep\" if the address stays with the same person.")
		return false
	}
	switch decision {
	case existingMailKeep:
		if err := s.webmail.Keep(r.Context(), address); err != nil {
			return failed(err)
		}
		return true
	case existingMailDelete:
		removal, err := s.webmail.Remove(r.Context(), address)
		if err != nil {
			return failed(err)
		}
		// Webmail that is switched off can't show the data to anybody, and it goes before it can.
		if removal.Later && !removal.Off {
			return unavailable(removal.Cause)
		}
		// Also empty folders: their names can say something.
		if _, err := maildir.Remove(mailRoot, domain.Name, localPart); err != nil {
			return failed(err)
		}
		return true
	case "":
	default:
		respondError(w, r, http.StatusBadRequest, "INVALID_EXISTING_MAIL", `existing_mail must be "keep" or "delete"`)
		return false
	}
	stored, err := maildir.HasStored(mailRoot, domain.Name, localPart)
	if err != nil {
		return failed(err)
	}
	if !stored {
		if stored, err = s.webmail.Left(r.Context(), address); err != nil {
			return unavailable(err)
		}
	}
	if stored {
		respondError(w, r, http.StatusConflict, "OLD_MAIL_EXISTS", oldMailMsg(address)+
			" Send existing_mail: \"delete\" to delete it, or \"keep\" to give it to the new mailbox.")
		return false
	}
	return true
}

func oldMailMsg(address string) string {
	return fmt.Sprintf("There is still data from an earlier mailbox %s: mail, filter rules, or webmail contacts and settings.", address)
}

func webmailUnavailableMsg(address string) string {
	return fmt.Sprintf("The webmail doesn't answer at the moment, so it isn't certain whether it still has contacts and settings from an earlier mailbox %s.", address)
}

// webmailPurgeInterval is how often the list of webmail data to delete is worked off.
// Short, so that nobody can use data of an earlier mailbox after webmail is switched on again.
const webmailPurgeInterval = 10 * time.Second

// StartWebmailPurger deletes the webmail data that couldn't be deleted together with
// its mailbox, as soon as the webmail can be reached.
func (s *Server) StartWebmailPurger() {
	ctx, cancel := context.WithCancel(context.Background())
	s.stopWebmailPurger = cancel
	go func() {
		tick := time.NewTicker(webmailPurgeInterval)
		defer tick.Stop()
		for {
			if err := s.webmail.RunList(ctx, s.logger); err != nil && ctx.Err() == nil {
				s.logger.Error("work off the list of webmail data to delete failed", "error", err)
			}
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
	}()
}

// StopWebmailPurger stops the background job if it is running.
func (s *Server) StopWebmailPurger() {
	if s.stopWebmailPurger != nil {
		s.stopWebmailPurger()
	}
}

func mailboxWithoutMailMsg(address string) string {
	return fmt.Sprintf("%[1]s is an alias, so this mailbox would get no mail. Delete the alias first, or add %[1]s to the addresses it forwards to.", address)
}

// aliasLeavesMailbox refuses an active alias that would take the mail of an active
// mailbox with the same address. On false, the answer has been written.
func (s *Server) aliasLeavesMailbox(w http.ResponseWriter, r *http.Request, domain *repository.Domain, localPart, destination string) bool {
	if localPart == "" { // a catch-all gets only what no mailbox takes
		return true
	}
	mb, err := s.mailboxes.GetByEmail(r.Context(), domain.ID, localPart)
	if err != nil {
		s.logger.Error("look for a mailbox with the alias's address failed", "error", err)
		respondError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to check the mailboxes")
		return false
	}
	address := localPart + "@" + domain.Name
	if mb != nil && mb.Active && !repository.DeliversTo(destination, address) {
		respondError(w, r, http.StatusConflict, "MAILBOX_EXISTS", fmt.Sprintf(
			"%[1]s is a mailbox, and this alias would take all its mail. To forward a copy and keep the mail, add %[1]s to the addresses the alias forwards to. To forward without a copy, use a filter rule of the mailbox, or switch the mailbox off.", address))
		return false
	}
	return true
}
