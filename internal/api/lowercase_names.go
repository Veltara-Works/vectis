package api

import (
	"context"
	"os"
	"path/filepath"
	"time"

	"github.com/Veltara-Works/vectis/internal/maildir"
	"github.com/Veltara-Works/vectis/internal/repository"
)

// LowercaseNames stores domains, mailboxes and aliases that were created with
// capitals in lower case, so that they start to work: Postfix and Dovecot look them
// up in lower case. New names are stored that way since v0.1.74. It runs at every
// start, because a restored backup can bring old names back, and before the erasures
// are applied again, which look for the mail under the stored name.
//
// A name stays as it is if the lower-case one exists already, or if the alias would
// take away the mail of a mailbox. root is the folder with everybody's mail.
func (s *Server) LowercaseNames(root string) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err := s.lowercaseNames(ctx, root); err != nil {
		s.logger.Error("names with capitals: they get no mail until they are stored in lower case", "error", err)
	}
}

func (s *Server) lowercaseNames(ctx context.Context, root string) error {
	domains, err := s.domains.ListMixedCase(ctx)
	if err != nil {
		return err
	}
	for _, d := range domains {
		done, err := s.domains.Lowercase(ctx, d.ID)
		if err != nil {
			return err
		}
		if !done {
			s.logger.Warn("domain gets no mail: its name has capitals, and the same name without them exists too", "domain", d.Name)
			continue
		}
		lower := repository.NormalizeLocalPart(d.Name)
		if maildir.SafeSegment(d.Name) {
			s.moveMail(filepath.Join(root, d.Name), filepath.Join(root, lower))
		}
		s.logger.Info("domain name stored in lower case", "before", d.Name, "now", lower)
	}

	mailboxes, err := s.mailboxes.ListMixedCase(ctx)
	if err != nil {
		return err
	}
	for _, m := range mailboxes {
		done, err := s.mailboxes.Lowercase(ctx, m.ID)
		if err != nil {
			return err
		}
		if !done {
			s.logger.Warn("mailbox gets no mail: its name has capitals, and the same name without them exists too", "mailbox", m.LocalPart+"@"+m.Domain)
			continue
		}
		lower := repository.NormalizeLocalPart(m.LocalPart)
		from, ok := maildir.UserDir(root, m.Domain, m.LocalPart)
		if to, ok2 := maildir.UserDir(root, m.Domain, lower); ok && ok2 {
			s.moveMail(from, to)
		}
		s.logger.Info("mailbox name stored in lower case", "before", m.LocalPart+"@"+m.Domain, "now", lower+"@"+m.Domain)
	}

	aliases, err := s.aliases.ListMixedCase(ctx)
	if err != nil {
		return err
	}
	for _, a := range aliases {
		lower := repository.NormalizeLocalPart(a.LocalPart)
		address := lower + "@" + a.Domain
		mb, err := s.mailboxes.GetByEmail(ctx, a.DomainID, lower)
		if err != nil {
			return err
		}
		if a.Active && mb != nil && mb.Active && !repository.DeliversTo(a.Destination, address) {
			s.logger.Warn("alias left as it is: in lower case it would take the mail of the mailbox with the same address", "alias", a.LocalPart+"@"+a.Domain)
			continue
		}
		done, err := s.aliases.Lowercase(ctx, a.ID)
		if err != nil {
			return err
		}
		if !done {
			s.logger.Warn("alias forwards nothing: its name has capitals, and the same name without them exists too", "alias", a.LocalPart+"@"+a.Domain)
			continue
		}
		s.logger.Info("alias name stored in lower case", "before", a.LocalPart+"@"+a.Domain, "now", address)
	}
	return nil
}

// moveMail renames a mail folder, unless there is none or the new name is taken.
func (s *Server) moveMail(from, to string) {
	if _, err := os.Lstat(from); os.IsNotExist(err) {
		return
	}
	if _, err := os.Lstat(to); err == nil {
		s.logger.Warn("mail folder not renamed: the new name is taken", "from", from, "to", to)
		return
	}
	if err := os.Rename(from, to); err != nil {
		s.logger.Error("mail folder not renamed", "from", from, "to", to, "error", err)
	}
}
