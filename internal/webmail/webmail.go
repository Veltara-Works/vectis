// Package webmail looks after what the webmail keeps about a mailbox: contacts,
// signature and settings. They are in the webmail's own database, which only the
// orchestrator can reach, and only while the webmail runs.
package webmail

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/Veltara-Works/vectis/internal/orchestrator"
	"github.com/Veltara-Works/vectis/internal/repository"
)

// askTimeout is longer than the orchestrator gives the webmail.
const askTimeout = 25 * time.Second

// Accounts is the webmail data of this server's mailboxes.
type Accounts struct {
	// Ask is orchestrator.Client.WebmailAccount. nil: there is no orchestrator, so
	// there is nothing to look after.
	Ask func(ctx context.Context, req orchestrator.WebmailRequest) (orchestrator.WebmailAccount, error)

	// Purges is what couldn't be deleted yet.
	Purges *repository.WebmailPurgeRepo

	logged map[string]bool // addresses whose failure RunList has logged
}

func (a *Accounts) ask(ctx context.Context, req orchestrator.WebmailRequest) (orchestrator.WebmailAccount, error) {
	ctx, cancel := context.WithTimeout(ctx, askTimeout)
	defer cancel()
	return a.Ask(ctx, req)
}

// Removal is what became of a request to delete webmail data.
type Removal struct {
	Found bool  // there was some, and it is deleted
	Later bool  // it is on the list, because the webmail can't be reached now
	Off   bool  // the webmail is switched off
	Cause error // why it can't be reached
}

// Note says what is still to come, for the person who deleted the mailbox.
func (r Removal) Note() string {
	switch {
	case r.Off:
		return "Webmail is switched off. The webmail contacts and settings of this mailbox are deleted when it is switched on again."
	case r.Later:
		return "The webmail doesn't answer at the moment. The webmail contacts and settings of this mailbox are deleted as soon as it does."
	}
	return ""
}

// Remove deletes the webmail data of address and ends its webmail sessions. What
// can't be done now is done by RunList. The error is about our own database only.
func (a *Accounts) Remove(ctx context.Context, address string) (Removal, error) {
	return a.remove(ctx, address, false)
}

// Erase is Remove for a data erasure: nobody can keep the data any more.
func (a *Accounts) Erase(ctx context.Context, address string) (Removal, error) {
	return a.remove(ctx, address, true)
}

// OrderErasure only makes sure that the data of address will be deleted.
func (a *Accounts) OrderErasure(ctx context.Context, address string) error {
	if a.Ask == nil {
		return nil
	}
	return a.Purges.Add(ctx, address, true)
}

func (a *Accounts) remove(ctx context.Context, address string, erasure bool) (Removal, error) {
	if a.Ask == nil {
		return Removal{}, nil
	}
	ctx = context.WithoutCancel(ctx) // the mailbox is gone, so this has to be finished
	// On the list first: then it is done even if this process ends in between.
	if err := a.Purges.Add(ctx, address, erasure); err != nil {
		return Removal{}, err
	}
	acc, err := a.ask(ctx, orchestrator.WebmailRequest{Address: address, Action: orchestrator.WebmailRemove})
	if err != nil {
		return Removal{Later: true, Cause: err}, nil
	}
	if acc.Off {
		return Removal{Later: true, Off: true}, nil
	}
	return Removal{Found: acc.Found}, a.Purges.Drop(ctx, address)
}

// Left reports whether there is webmail data of address from an earlier mailbox.
// Call it before creating a mailbox. While webmail is switched off nobody can know,
// so what there is will be deleted when it is switched on.
func (a *Accounts) Left(ctx context.Context, address string) (bool, error) {
	if a.Ask == nil {
		return false, nil
	}
	acc, err := a.ask(ctx, orchestrator.WebmailRequest{Address: address, Action: orchestrator.WebmailLook})
	if err != nil {
		return false, err
	}
	if acc.Off {
		return false, a.Purges.Add(ctx, address, false)
	}
	return acc.Found, nil
}

// Keep leaves the webmail data of address to its next mailbox, unless it has to be
// deleted because of an erasure.
func (a *Accounts) Keep(ctx context.Context, address string) error {
	if a.Ask == nil {
		return nil
	}
	return a.Purges.Cancel(ctx, address)
}

// Export returns the webmail data of address. Without Data, Off and TooLarge say that
// there can be some all the same.
func (a *Accounts) Export(ctx context.Context, address string) (orchestrator.WebmailAccount, error) {
	if a.Ask == nil {
		return orchestrator.WebmailAccount{}, nil
	}
	return a.ask(ctx, orchestrator.WebmailRequest{Address: address, Action: orchestrator.WebmailExport})
}

// RunList deletes what is on the list, as far as the webmail can be reached. Somebody
// who got the address later keeps what they have: a restored backup can bring back
// an entry that was done long ago.
func (a *Accounts) RunList(ctx context.Context, logger *slog.Logger) error {
	if a.Ask == nil {
		return nil
	}
	list, err := a.Purges.List(ctx)
	if err != nil {
		return err
	}
	for _, p := range list {
		acc, err := a.ask(ctx, orchestrator.WebmailRequest{
			Address: p.Address, Action: orchestrator.WebmailRemove, Before: p.RequestedAt.Unix(),
		})
		var refused *orchestrator.APIError
		if errors.As(err, &refused) { // about this address perhaps, so go on with the others
			if !a.logged[p.Address] {
				logger.Error("webmail data that has to be deleted is still there, trying again", "address", p.Address, "error", err)
				if a.logged == nil {
					a.logged = map[string]bool{}
				}
				a.logged[p.Address] = true
			}
			continue
		}
		if err != nil || acc.Off {
			return nil // not yet: the next run tries again
		}
		delete(a.logged, p.Address)
		if err := a.Purges.Done(ctx, p); err != nil {
			return err
		}
		logger.Info("deleted webmail data that was waiting", "found", acc.Found)
	}
	return nil
}
