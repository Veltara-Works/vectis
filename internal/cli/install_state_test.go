package cli

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Veltara-Works/vectis/internal/config"
	"github.com/Veltara-Works/vectis/internal/engine"
	"github.com/Veltara-Works/vectis/internal/repository"
)

func TestOtherVersionProblem(t *testing.T) {
	live := []byte("services:\n  api:\n    image: ghcr.io/veltara-works/vectis-api:v0.1.72@sha256:" + strings.Repeat("a", 64) + "\n")
	for _, c := range []struct {
		name      string
		live      []byte
		cli       string
		installed bool
		want      string
	}{
		{"new server", nil, "v0.1.73", false, ""},
		{"same version", live, "v0.1.72", true, ""},
		{"left behind by an installation that failed", live, "v0.1.73", false, ""},
		{"newer program", live, "v0.1.73", true, "sudo vectis update apply"},
		{"older program", live, "v0.1.71", true, "sudo vectis update self"},
	} {
		got := otherVersionProblem(c.live, c.cli, c.installed)
		if (got == "") != (c.want == "") || !strings.Contains(got, c.want) {
			t.Errorf("%s: %q, want %q in it", c.name, got, c.want)
		}
	}
}

// A second install must not take the signatures away from the domains that are there.
func TestInstallFilterFiles(t *testing.T) {
	const signing = "rspamd/dkim_signing.conf"
	key, selector := "/var/vectis/dkim/a.test.key", "vectis"
	domains := domainData{domains: []repository.Domain{{Name: "a.test", Active: true, DKIMEnabled: true, DKIMKeyPath: &key, DKIMSelector: selector}}}
	cfg, secrets := &config.VectisConfig{Hostname: "mail.a.test"}, &config.VectisSecrets{}

	dir := t.TempDir()
	files, err := installFilterFiles(dir, cfg, secrets, func() (domainData, error) { return domains, nil })
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if !strings.HasPrefix(f.RelPath, "rspamd/") {
			t.Errorf("%s isn't a file of the spam filter", f.RelPath)
		}
	}
	if err := engine.WriteFiles(dir, files); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, signing)); !strings.Contains(string(got), "a.test") {
		t.Fatalf("%s has no signature for the domain:\n%s", signing, got)
	}

	// The database can't be read: what is there stays, what is missing is written.
	missing := files[slices.IndexFunc(files, func(f engine.GeneratedFile) bool { return f.RelPath != signing })].RelPath
	if err := os.Remove(filepath.Join(dir, missing)); err != nil {
		t.Fatal(err)
	}
	files, err = installFilterFiles(dir, cfg, secrets, func() (domainData, error) { return domainData{}, errors.New("no database") })
	if err == nil || len(files) != 1 || files[0].RelPath != missing {
		t.Errorf("without a database: %d files, %v; want only %s and the error", len(files), err, missing)
	}
}

func TestOnlyRunning(t *testing.T) {
	before := []containerState{{Service: "rspamd", State: "running"}, {Service: "traefik", State: "created"}}
	actions := []engine.ServiceAction{{Service: "postfix", Action: "reload"}, {Service: "rspamd", Action: "reload"}, {Service: "traefik", Action: "restart"}}
	if got := onlyRunning(actions, before); len(got) != 1 || got[0].Service != "rspamd" {
		t.Errorf("%v; want only rspamd, which ran before", got)
	}
}

func TestReserveStarting(t *testing.T) {
	ready := &orchReservation{}
	for _, c := range []struct {
		name          string
		answers       int // how many tries it takes until it answers
		err           error
		running       bool
		timeout       time.Duration
		want          *orchReservation
		tries, atMost int
	}{
		{"answers", 1, nil, true, time.Minute, ready, 1, 1},
		{"is starting", 3, nil, true, time.Minute, ready, 3, 3},
		{"isn't running", 99, nil, false, time.Minute, nil, 1, 1},
		{"never answers", 1 << 30, nil, true, 20 * time.Millisecond, nil, 2, 1 << 30},
		{"is busy", 99, errors.New("update running"), true, time.Minute, nil, 1, 1},
	} {
		tries, told := 0, 0
		got, err := reserveStarting(c.timeout, time.Millisecond, func() { told++ }, func() (*orchReservation, error) {
			if tries++; tries >= c.answers {
				return ready, nil
			}
			return nil, c.err
		}, func() bool { return c.running })
		if got != c.want || err != c.err || tries < c.tries || tries > c.atMost {
			t.Errorf("%s: %v, %v after %d tries", c.name, got, err, tries)
		}
		if want := min(tries-1, 1); told != want {
			t.Errorf("%s: told %d times that it waits, want %d", c.name, told, want)
		}
	}
}

func TestAddMissing(t *testing.T) {
	states := addMissing([]containerState{{Service: "api", State: "running", Health: "healthy"}}, "api\nrspamd\n")
	if _, broken := sortStates(states); len(states) != 2 || strings.Join(broken, " ") != "rspamd (missing)" {
		t.Errorf("%v, broken %q; want rspamd to be missed", states, broken)
	}
}

func TestWaitForServices(t *testing.T) {
	list := func(outputs ...string) func() ([]containerState, error) {
		return func() ([]containerState, error) {
			out := outputs[0]
			if len(outputs) > 1 {
				outputs = outputs[1:]
			}
			return parseContainerStates([]byte(out))
		}
	}
	line := func(service, state, health string) string {
		return `{"Service":"` + service + `","State":"` + state + `","Health":"` + health + `","Name":"vectis-` + service + "\"}\n"
	}
	good := line("api", "running", "healthy") + line("cert-extractor", "running", "")
	for _, c := range []struct {
		name             string
		outputs          []string
		starting, broken string
		fails            bool
	}{
		{"all work", []string{good}, "", "", false},
		{"works after a while", []string{"", good + line("traefik", "restarting", ""), good + line("traefik", "running", "healthy")}, "", "", false},
		{"only ClamAV is starting", []string{good + line("clamav", "running", "starting")}, "clamav", "", false},
		{"slow", []string{good + line("dovecot", "running", "starting")}, "dovecot", "", false},
		{"broken", []string{good + line("traefik", "created", "") + line("rspamd", "running", "unhealthy") + line("clamav", "exited", "")},
			"", "clamav (exited) rspamd (unhealthy) traefik (created)", false},
		{"one list, as from an older Compose", []string{`[{"Service":"api","State":"running","Health":"healthy"},{"Service":"traefik","State":"exited","Health":""}]`},
			"", "traefik (exited)", false},
		{"docker doesn't answer", []string{""}, "", "", true},
		{"not what we expect", []string{"no such option"}, "", "", true},
	} {
		timeout := 0
		if len(c.outputs) > 1 {
			timeout = 5
		}
		starting, broken, err := waitForServices(time.Duration(timeout)*time.Second, 1, list(c.outputs...))
		if strings.Join(starting, " ") != c.starting || strings.Join(broken, " ") != c.broken || (err != nil) != c.fails {
			t.Errorf("%s: starting %q, broken %q, %v", c.name, starting, broken, err)
		}
	}
}
