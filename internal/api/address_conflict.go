package api

import (
	"fmt"
	"net/http"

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
