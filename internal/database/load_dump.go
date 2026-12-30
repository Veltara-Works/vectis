package database

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"syscall"
)

// beforeDump runs ahead of the dump, and afterDump behind it, all in one
// transaction. It isn't psql --single-transaction, because that commits when the
// input ends, also if it ended early: a load that is interrupted halfway would
// leave half a database.
//
// The list of erased people has to outlive a restore: it exists to repeat an
// erasure that a dump from before it would undo (GDPR Art. 17).
//
// The dump drops only what is in it. A table that a later release has added would
// stay, and that release's migration would then fail on it. So the load starts
// from the empty schema public that initdb makes.
const beforeDump = `
BEGIN;
SET LOCAL client_min_messages = warning;
SET LOCAL lock_timeout = '1min';
CREATE TEMP TABLE kept_erasures (id uuid, subject_email text, domain text, local_part text, erased_at timestamptz, erased_by uuid);
DO $$ BEGIN
	IF to_regclass('public.erasure_tombstones') IS NOT NULL THEN
		INSERT INTO pg_temp.kept_erasures
		SELECT id, subject_email, domain, local_part, erased_at, erased_by FROM public.erasure_tombstones;
	END IF;
END $$;
DROP SCHEMA public CASCADE;
CREATE SCHEMA public AUTHORIZATION pg_database_owner;
COMMENT ON SCHEMA public IS 'standard public schema';
GRANT USAGE ON SCHEMA public TO PUBLIC;
`

// afterDump puts the erasures back that the dump doesn't have. The api repeats
// every erasure on the list when it starts, for what is from before its date. If an
// address was given out again and then erased a second time, that is the later date.
const afterDump = `
DO $$ BEGIN
	IF to_regclass('public.erasure_tombstones') IS NOT NULL THEN
		INSERT INTO public.erasure_tombstones (id, subject_email, domain, local_part, erased_at, erased_by)
		SELECT id, subject_email, domain, local_part, erased_at, erased_by FROM pg_temp.kept_erasures
		ON CONFLICT (subject_email) DO UPDATE SET erased_at = excluded.erased_at, erased_by = excluded.erased_by
		WHERE erasure_tombstones.erased_at < excluded.erased_at;
	END IF;
END $$;
COMMIT;
`

// dumpEnd is the last thing that pg_dump writes into a plain dump, apart from a
// \unrestrict line in newer releases.
const dumpEnd = "\n-- PostgreSQL database dump complete\n"

// wholeDump passes a dump on. If the dump was cut off, it returns an error at the
// end, so that the COMMIT after it is never sent.
type wholeDump struct {
	dump io.Reader
	tail []byte
	read atomic.Bool // to its end, so COMMIT is next
}

func (w *wholeDump) Read(p []byte) (int, error) {
	n, err := w.dump.Read(p)
	w.tail = append(w.tail, p[max(0, n-1024):n]...)
	w.tail = append(w.tail[:0], w.tail[max(0, len(w.tail)-1024):]...)
	if err == io.EOF {
		if !bytes.Contains(w.tail, []byte(dumpEnd)) {
			return n, errors.New("the dump is incomplete, its end is missing")
		}
		w.read.Store(true)
	}
	return n, err
}

// LoadDump replaces the whole database with a plain pg_dump of it. After an error
// the database is as it was. That is also why the end of psql's context stops the
// load only until COMMIT is on its way.
//
// psql is the command with its connection options. It has to connect as the
// superuser. The application role doesn't own everything in a dump (the pgcrypto
// extension, for one), and without ON_ERROR_STOP psql would report success after
// PostgreSQL has discarded the lot.
func LoadDump(psql *exec.Cmd, dump io.Reader) error {
	psql.Args = append(psql.Args, "--no-psqlrc", "--quiet", "--set", "ON_ERROR_STOP=1", "--file", "-")
	whole := &wholeDump{dump: dump}
	psql.Stdin = io.MultiReader(strings.NewReader(beforeDump), whole, strings.NewReader(afterDump))
	psql.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} // Ctrl-C ends the context, and only that
	stopped := false
	psql.Cancel = func() error {
		if whole.read.Load() {
			return os.ErrProcessDone
		}
		stopped = true
		return psql.Process.Kill()
	}
	var messages strings.Builder
	psql.Stderr = &messages // stdout has the results of the queries in the dump
	err := psql.Run()
	if err != nil && stopped {
		return errors.New("stopped before the end of the dump")
	}
	if err != nil {
		return fmt.Errorf("psql: %w: %s", err, strings.TrimSpace(messages.String()))
	}
	return nil
}

// ContainerPSQL returns a psql for LoadDump that runs in the Postgres container,
// as the superuser over the local socket. The password is for an installation that
// asks for one there; it doesn't show up in a process list.
func ContainerPSQL(ctx context.Context, container, superuser, dbName, password string) *exec.Cmd {
	args := []string{"exec", "-i"}
	if password != "" {
		args = append(args, "-e", "PGPASSWORD")
	}
	cmd := exec.CommandContext(ctx, "docker", append(args, container, "psql", "--username", superuser, "--dbname", dbName)...)
	if password != "" {
		cmd.Env = append(os.Environ(), "PGPASSWORD="+password)
	}
	return cmd
}
