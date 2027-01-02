package repository

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// WebmailPurge is an address whose webmail contacts and settings have to go.
type WebmailPurge struct {
	Address     string
	RequestedAt time.Time
}

// WebmailPurgeRepo is the list of webmail data that couldn't be deleted yet.
type WebmailPurgeRepo struct {
	db *pgxpool.Pool
}

// NewWebmailPurgeRepo creates a new webmail purge repository.
func NewWebmailPurgeRepo(db *pgxpool.Pool) *WebmailPurgeRepo {
	return &WebmailPurgeRepo{db: db}
}

// Add puts an address on the list, or renews its entry. An entry of an erasure stays one.
func (r *WebmailPurgeRepo) Add(ctx context.Context, address string, erasure bool) error {
	_, err := r.db.Exec(ctx, `INSERT INTO webmail_purges (address, erasure) VALUES ($1, $2)
		ON CONFLICT (address) DO UPDATE SET requested_at = clock_timestamp(), erasure = webmail_purges.erasure OR excluded.erasure`,
		strings.ToLower(address), erasure)
	if err != nil {
		return fmt.Errorf("add webmail purge: %w", err)
	}
	return nil
}

// Drop takes an address off the list.
func (r *WebmailPurgeRepo) Drop(ctx context.Context, address string) error {
	if _, err := r.db.Exec(ctx, `DELETE FROM webmail_purges WHERE address = $1`, strings.ToLower(address)); err != nil {
		return fmt.Errorf("drop webmail purge: %w", err)
	}
	return nil
}

// Cancel takes an address off the list, unless an erasure put it there.
func (r *WebmailPurgeRepo) Cancel(ctx context.Context, address string) error {
	if _, err := r.db.Exec(ctx, `DELETE FROM webmail_purges WHERE address = $1 AND NOT erasure`, strings.ToLower(address)); err != nil {
		return fmt.Errorf("cancel webmail purge: %w", err)
	}
	return nil
}

// Done takes an entry off the list, unless it was renewed in the meantime.
func (r *WebmailPurgeRepo) Done(ctx context.Context, p WebmailPurge) error {
	if _, err := r.db.Exec(ctx, `DELETE FROM webmail_purges WHERE address = $1 AND requested_at = $2`, p.Address, p.RequestedAt); err != nil {
		return fmt.Errorf("finish webmail purge: %w", err)
	}
	return nil
}

// List returns the addresses on the list, the oldest first.
func (r *WebmailPurgeRepo) List(ctx context.Context) ([]WebmailPurge, error) {
	rows, err := r.db.Query(ctx, `SELECT address, requested_at FROM webmail_purges ORDER BY requested_at`)
	if err != nil {
		return nil, fmt.Errorf("list webmail purges: %w", err)
	}
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[WebmailPurge])
	if err != nil {
		return nil, fmt.Errorf("list webmail purges: %w", err)
	}
	return list, nil
}
