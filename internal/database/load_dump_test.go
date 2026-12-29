package database

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type readerFunc func(p []byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

// An interruption stops the load as long as the dump isn't read to its end. After
// that, COMMIT is on its way, and only psql knows how it ends.
func TestLoadDumpInterrupted(t *testing.T) {
	for name, tc := range map[string]struct {
		slow time.Duration // how long it takes to read the dump
		want string        // what psql has got; empty if it must not end by itself
	}{
		"while it is read": {slow: 500 * time.Millisecond},
		"afterwards":       {want: "COMMIT;"},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
			defer cancel()
			content := strings.NewReader("SELECT 1;\n--\n" + dumpEnd[1:] + "--\n\n")
			dump := readerFunc(func(p []byte) (int, error) { time.Sleep(tc.slow); return content.Read(p) })
			got := filepath.Join(t.TempDir(), "got")
			err := LoadDump(exec.CommandContext(ctx, "sh", "-c", `sql=$(cat); sleep 0.6; echo "$sql" >"$0"`, got), dump)
			sql, _ := os.ReadFile(got)
			if tc.want == "" && (err == nil || err.Error() != "stopped before the end of the dump" || len(sql) != 0) ||
				tc.want != "" && (err != nil || !strings.Contains(string(sql), tc.want)) {
				t.Errorf("error %v, psql got %q", err, sql)
			}
		})
	}
}

// The results of the queries in the dump say nothing about what went wrong.
func TestLoadDumpError(t *testing.T) {
	err := LoadDump(exec.CommandContext(context.Background(), "sh", "-c", `cat >/dev/null; echo "(1 row)"; echo "ERROR:  disk full" >&2; exit 3`), strings.NewReader(dumpEnd))
	if err == nil || err.Error() != "psql: exit status 3: ERROR:  disk full" {
		t.Errorf("error %v", err)
	}
}
