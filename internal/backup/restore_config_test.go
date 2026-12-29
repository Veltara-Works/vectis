package backup

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// Ctrl-C between two calls of docker compose stops the restore, during one it waits
// for the end.
func TestComposeRunsToItsEnd(t *testing.T) {
	bin := t.TempDir()
	done := filepath.Join(bin, "done")
	if err := os.WriteFile(filepath.Join(bin, "docker"), []byte("#!/bin/sh\nsleep 0.5\necho \"$*\" >>'"+done+"'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	mgr := NewManager(nil, quietLogger(), DefaultConfig())
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	if err := mgr.stopServices(ctx); err != nil {
		t.Errorf("interrupted: %v", err)
	}
	if err := mgr.startServices(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("started after the interruption: %v", err)
	}
	if b, _ := os.ReadFile(done); string(b) != "compose -f "+mgr.cfg.ComposePath+" stop\n" {
		t.Errorf("calls to their end: %q", b)
	}
}

func TestWaitForConfig(t *testing.T) {
	type look struct {
		healthy bool
		release string
		err     error
	}
	down := errors.New("connection refused")
	for name, tc := range map[string]struct {
		looks []look // the last one repeats
		want  string // part of the error; empty means written
	}{
		"written, not healthy yet":     {looks: []look{{}, {}, {release: "v0.1.72"}}},
		"written and healthy":          {looks: []look{{healthy: true, release: "v0.1.72"}}},
		"tried without success":        {looks: []look{{}, {healthy: true}}, want: "could not write it"},
		"valkey is away for a moment":  {looks: []look{{healthy: true, err: down}, {healthy: true, release: "v0.1.72"}}},
		"never gets that far":          {looks: []look{{}}, want: "in time"},
		"valkey stays away":            {looks: []look{{healthy: true, err: down}}, want: "in time"},
		"an old answer is not a value": {looks: []look{{release: "v0.1.72", err: down}, {healthy: true}}, want: "could not write it"},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()
			n := 0
			current := func() look { return tc.looks[min(n, len(tc.looks)-1)] }
			err := waitForConfig(ctx, time.Millisecond,
				func(context.Context) bool { return current().healthy },
				func(context.Context) (string, error) { l := current(); n++; return l.release, l.err })
			if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Errorf("got %v, want %q", err, tc.want)
			}
		})
	}
}

// The configuration is written when the data is back and before the services
// start. If that fails, they start all the same and the restore says so.
func TestRestoreWritesConfigBeforeServicesStart(t *testing.T) {
	for name, configErr := range map[string]error{"written": nil, "not written": errors.New("no luck")} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			cfg := DefaultConfig()
			cfg.DKIMDir = filepath.Join(root, "dkim")
			cfg.ConfigDir = filepath.Join(root, "etc-vectis")
			key, conf := filepath.Join(cfg.DKIMDir, "example.com", "k.key"), filepath.Join(cfg.ConfigDir, "config.yaml")
			for _, f := range []string{key, conf} {
				if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(f, []byte("from the backup"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			mgr := NewManager(nil, quietLogger(), cfg)

			asm := filepath.Join(root, "asm")
			if err := os.Mkdir(asm, 0o700); err != nil {
				t.Fatal(err)
			}
			for dir, name := range map[string]string{cfg.DKIMDir: "dkim.tar", cfg.ConfigDir: "config.tar"} {
				if err := mgr.archiveDirectory(context.Background(), dir, filepath.Join(asm, name)); err != nil {
					t.Fatal(err)
				}
			}
			archive := filepath.Join(root, "vectis-20261228-120000.tar.gz")
			if err := mgr.createFinalArchive(context.Background(), asm, archive); err != nil {
				t.Fatal(err)
			}
			for _, f := range []string{key, conf} {
				if err := os.WriteFile(f, []byte("newer"), 0o600); err != nil {
					t.Fatal(err)
				}
			}

			var steps []string
			step := func(name string, err error) func(context.Context) error {
				return func(context.Context) error { steps = append(steps, name); return err }
			}
			mgr.stopServicesFn = step("stop", nil)
			mgr.startServicesFn = step("start", nil)
			mgr.healthCheckFn = step("check", nil)
			mgr.writeConfigFn = func(context.Context) error {
				for _, f := range []string{key, conf} {
					if b, _ := os.ReadFile(f); string(b) != "from the backup" {
						t.Errorf("%s is %q while the configuration is written", f, b)
					}
				}
				steps = append(steps, "config")
				return configErr
			}

			_, err := mgr.Restore(context.Background(), archive, nil)
			if configErr == nil && err != nil {
				t.Errorf("Restore: %v", err)
			}
			if configErr != nil && (!errors.Is(err, ErrConfigNotWritten) || !errors.Is(err, configErr)) {
				t.Errorf("Restore: %v, want ErrConfigNotWritten with the reason", err)
			}
			if want := []string{"stop", "config", "start", "check"}; !slices.Equal(steps, want) {
				t.Errorf("steps %v, want %v", steps, want)
			}
		})
	}
}
