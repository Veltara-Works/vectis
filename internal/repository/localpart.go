package repository

import (
	"context"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
)

// NormalizeLocalPart gives the form in which the part of an address before the @
// is stored. Postfix and Dovecot look addresses up in lower case, so a name stored
// with capitals gets no mail and can't sign in.
func NormalizeLocalPart(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

// MixedCaseAddress is a mailbox or alias from before names were stored in lower case.
type MixedCaseAddress struct {
	ID          string
	DomainID    string
	Domain      string
	LocalPart   string
	Destination string // aliases only
	Active      bool
}

const listMixedCase = `SELECT t.id, t.domain_id, d.name, t.%s, %s, t.active FROM %s t JOIN domains d ON d.id = t.domain_id
	WHERE t.%[1]s <> LOWER(t.%[1]s) ORDER BY t.created_at, t.id`

// lowercase leaves updated_at alone: an erasure keeps what changed after it.
const lowercase = `UPDATE %s t SET %s = LOWER(%[2]s) WHERE id = $1
	AND NOT EXISTS (SELECT 1 FROM %[1]s o WHERE o.domain_id = t.domain_id AND o.%[2]s = LOWER(t.%[2]s) AND o.id <> t.id)`

// ListMixedCase returns the mailboxes whose name has capitals.
func (r *MailboxRepo) ListMixedCase(ctx context.Context) ([]MixedCaseAddress, error) {
	rows, err := r.db.Query(ctx, fmt.Sprintf(listMixedCase, "local_part", "''", "mailboxes"))
	return scanMixedCase(rows, err)
}

// ListMixedCase returns the aliases whose name has capitals.
func (r *AliasRepo) ListMixedCase(ctx context.Context) ([]MixedCaseAddress, error) {
	rows, err := r.db.Query(ctx, fmt.Sprintf(listMixedCase, "source_local_part", "t.destination", "aliases"))
	return scanMixedCase(rows, err)
}

func scanMixedCase(rows pgx.Rows, err error) ([]MixedCaseAddress, error) {
	if err == nil {
		var list []MixedCaseAddress
		if list, err = pgx.CollectRows(rows, pgx.RowToStructByPos[MixedCaseAddress]); err == nil {
			return list, nil
		}
	}
	return nil, fmt.Errorf("list names with capitals: %w", err)
}

// Lowercase stores a mailbox's name in lower case. It reports false, and changes
// nothing, if the domain already has a mailbox with that name.
func (r *MailboxRepo) Lowercase(ctx context.Context, id string) (bool, error) {
	tag, err := r.db.Exec(ctx, fmt.Sprintf(lowercase, "mailboxes", "local_part"), id)
	if err != nil {
		return false, fmt.Errorf("store mailbox name in lower case: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}

// Lowercase stores an alias's name in lower case. It reports false, and changes
// nothing, if the domain already has an alias with that name.
func (r *AliasRepo) Lowercase(ctx context.Context, id string) (bool, error) {
	tag, err := r.db.Exec(ctx, fmt.Sprintf(lowercase, "aliases", "source_local_part"), id)
	if err != nil {
		return false, fmt.Errorf("store alias name in lower case: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}

// DeliversTo reports whether address is one of an alias's comma-separated destinations.
func DeliversTo(destination, address string) bool {
	for _, d := range strings.Split(destination, ",") {
		if strings.EqualFold(strings.TrimSpace(d), address) {
			return true
		}
	}
	return false
}

// TakingMailOf returns the active alias that has the address of a mailbox and
// doesn't deliver to it, or nil. Postfix asks the aliases first, so such a mailbox
// gets no mail.
func (r *AliasRepo) TakingMailOf(ctx context.Context, domain *Domain, localPart string) (*Alias, error) {
	a, err := r.GetBySource(ctx, domain.ID, localPart)
	if err != nil || a == nil || !a.Active || DeliversTo(a.Destination, localPart+"@"+domain.Name) {
		return nil, err
	}
	return a, nil
}

// MixedCaseDomain is a domain from before names were stored in lower case.
type MixedCaseDomain struct {
	ID   string
	Name string
}

// ListMixedCase returns the domains whose name has capitals.
func (r *DomainRepo) ListMixedCase(ctx context.Context) ([]MixedCaseDomain, error) {
	rows, err := r.db.Query(ctx, `SELECT id, name FROM domains WHERE name <> LOWER(name) ORDER BY created_at, id`)
	if err != nil {
		return nil, fmt.Errorf("list domains with capitals: %w", err)
	}
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[MixedCaseDomain])
	if err != nil {
		return nil, fmt.Errorf("list domains with capitals: %w", err)
	}
	return list, nil
}

// Lowercase stores a domain's name in lower case. It reports false, and changes
// nothing, if there is a domain with that name already.
func (r *DomainRepo) Lowercase(ctx context.Context, id string) (bool, error) {
	tag, err := r.db.Exec(ctx, `UPDATE domains t SET name = LOWER(name) WHERE id = $1
		AND NOT EXISTS (SELECT 1 FROM domains o WHERE o.name = LOWER(t.name) AND o.id <> t.id)`, id)
	if err != nil {
		return false, fmt.Errorf("store domain name in lower case: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}
