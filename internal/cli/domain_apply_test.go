package cli

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Veltara-Works/vectis/internal/engine"
	"github.com/Veltara-Works/vectis/internal/repository"
)

func TestWriteDomainChange(t *testing.T) {
	cfg, secrets := validConfig(), validSecrets()
	domain := func(name string, greylist *bool) repository.Domain {
		key := "/var/vectis/dkim/" + name + "/s1.key"
		return repository.Domain{ID: name, Name: name, Active: true, DKIMEnabled: true, DKIMSelector: "s1", DKIMKeyPath: &key, GreylistEnabled: greylist}
	}
	on := true
	plain, added, greylisted := domain("one.example", nil), domain("two.example", nil), domain("grey.example", &on)
	noKey := added
	noKey.DKIMKeyPath = nil
	lists := []engine.SpamListInfo{{DomainName: "grey.example", Kind: "allow", Scope: "domain", Pattern: "partner.example"}}

	for _, c := range []struct {
		name          string
		before, after domainData
		want          []string
		action        string // for rspamd
	}{
		{"added", domainData{domains: []repository.Domain{plain}}, domainData{domains: []repository.Domain{plain, added}},
			[]string{"rspamd/dkim_signing.conf"}, "reload"},
		{"the first one", domainData{}, domainData{domains: []repository.Domain{plain}},
			[]string{"rspamd/dkim_signing.conf"}, "reload"},
		{"added without a DKIM key", domainData{domains: []repository.Domain{plain}}, domainData{domains: []repository.Domain{plain, noKey}},
			nil, "none"},
		// Greylisting is on for one domain only, so settings.conf has to switch it off for the new one.
		{"added next to a greylisted domain, no key", domainData{domains: []repository.Domain{greylisted}}, domainData{domains: []repository.Domain{greylisted, noKey}},
			[]string{"rspamd/settings.conf"}, "reload"},
		{"the greylisted one removed", domainData{domains: []repository.Domain{plain, greylisted}, spamLists: lists}, domainData{domains: []repository.Domain{plain}},
			[]string{"rspamd/actions.conf", "rspamd/dkim_signing.conf", "rspamd/greylist.conf", "rspamd/maps/allow_domain.map", "rspamd/settings.conf"}, "reload"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			// As in a container: the file is mounted on its own, so it has to stay the same file.
			signing := filepath.Join(dir, "rspamd/dkim_signing.conf")
			if err := os.MkdirAll(filepath.Dir(signing), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(signing, []byte("old"), 0o640); err != nil {
				t.Fatal(err)
			}
			mounted, err := os.Open(signing)
			if err != nil {
				t.Fatal(err)
			}
			defer mounted.Close()

			diffs, err := writeDomainChange(dir, &cfg, &secrets, c.before, c.after)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, d := range diffs {
				got = append(got, d.RelPath)
			}
			slices.Sort(got)
			if !slices.Equal(got, c.want) {
				t.Errorf("changed %v, want %v", got, c.want)
			}
			for _, a := range engine.DetermineActions(diffs) {
				if want := map[bool]string{true: c.action, false: "none"}[a.Service == "rspamd"]; a.Action != want {
					t.Errorf("%s: %s, want %s", a.Service, a.Action, want)
				}
			}

			var written []string
			_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, _ error) error {
				if rel, _ := filepath.Rel(dir, p); !d.IsDir() && (rel != "rspamd/dkim_signing.conf" || slices.Contains(c.want, rel)) {
					written = append(written, rel)
				}
				return nil
			})
			slices.Sort(written)
			if !slices.Equal(written, c.want) {
				t.Errorf("wrote %v, want %v", written, c.want)
			}

			content, err := os.ReadFile(signing)
			if err != nil {
				t.Fatal(err)
			}
			inContainer := make([]byte, 1<<20)
			n, _ := mounted.Read(inContainer)
			if string(inContainer[:n]) != string(content) {
				t.Error("dkim_signing.conf was replaced, so a container would still see the old one")
			}
			if !slices.Contains(c.want, "rspamd/dkim_signing.conf") {
				return
			}
			for _, d := range c.after.domains {
				if !strings.Contains(string(content), d.Name+" {") {
					t.Errorf("dkim_signing.conf doesn't list %s", d.Name)
				}
			}
			if len(c.before.domains) > len(c.after.domains) && strings.Contains(string(content), "grey.example") {
				t.Error("dkim_signing.conf still lists the removed domain")
			}
		})
	}
}

func TestHowToFinish(t *testing.T) {
	const same, older, newer = "run: sudo vectis config apply", "run: sudo vectis update self && sudo vectis config apply",
		`click "Reload Config" on the dashboard; mail and web may restart briefly`
	for _, c := range []struct{ cli, running, want string }{
		{"v0.1.72", "v0.1.72", same},
		{"dev", "dev", same},
		{"v0.1.72", "", same}, // compose file not readable
		{"v0.1.72", "v0.1.73", older},
		{"v0.1.73-rc1", "v0.1.73", older},
		{"v0.1.73", "v0.1.72", newer},
		{"v0.1.72", "v0.1.73-rc1", newer}, // update self has no release candidates
		{"dev", "v0.1.72", newer},
	} {
		if got := howToFinish(c.cli, c.running); got != c.want {
			t.Errorf("command %s, server %s: got %q, want %q", c.cli, c.running, got, c.want)
		}
	}
}
