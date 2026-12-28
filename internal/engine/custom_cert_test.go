package engine

import (
	"reflect"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/Veltara-Works/vectis/internal/config"
)

// The certificate of tls.provider custom has to reach every service (#432).
func TestCustomCertificate(t *testing.T) {
	type service struct {
		Entrypoint []string `yaml:"entrypoint"`
		Command    []string `yaml:"command"`
		Volumes    []any    `yaml:"volumes"`
	}
	var live []byte // the compose file of the last render
	render := func(tls config.TLSConfig) (map[string]service, map[string]any) {
		t.Helper()
		data := testData()
		data.TLS, data.Version = tls, "v0.0.1"
		files, err := Generate(data)
		if err != nil {
			t.Fatal(err)
		}
		var compose struct {
			Services map[string]service `yaml:"services"`
		}
		var traefik map[string]any
		for _, f := range files {
			switch f.RelPath {
			case "docker-compose.yml":
				live = f.Content
				err = yaml.Unmarshal(f.Content, &compose)
			case "traefik/dynamic.yml":
				err = yaml.Unmarshal(f.Content, &traefik)
			}
			if err != nil {
				t.Fatalf("%s: %v", f.RelPath, err)
			}
		}
		return compose.Services, traefik
	}

	own := config.TLSConfig{Provider: "custom",
		CertPath: `/etc/my "own" $certs/live/mail/fullchain.pem`, KeyPath: "/etc/ssl/private/mail.key"}
	services, traefik := render(own)
	uses := func(what string, change func(*config.TLSConfig), want bool) {
		t.Helper()
		tls := own
		change(&tls)
		if got := ComposeUsesCert(live, tls); got != want {
			t.Errorf("%s: the server uses these files: %v, want %v", what, got, want)
		}
	}
	uses("nothing changed", func(*config.TLSConfig) {}, true)
	uses("another key", func(c *config.TLSConfig) { c.KeyPath = "/etc/ssl/private/new.key" }, false)
	uses("another certificate", func(c *config.TLSConfig) { c.CertPath = "/etc/new.pem" }, false)
	uses("no path", func(c *config.TLSConfig) { c.CertPath = "" }, false)
	uses("Let's Encrypt", func(c *config.TLSConfig) { c.Provider = "letsencrypt" }, false)
	got := services["cert-extractor"]
	bind := func(source, target string) map[string]any {
		return map[string]any{"type": "bind", "source": source, "target": target, "read_only": true, "bind": map[string]any{"create_host_path": true}}
	}
	want := service{
		Entrypoint: []string{"vectis", "tls", "copy-custom"},
		Command:    []string{"--cert", `/host/etc/my "own" $$certs/live/mail/fullchain.pem`, "--key", "/host/etc/ssl/private/mail.key", "--hostname=mail.example.com"},
		Volumes: []any{"traefik-acme:/var/traefik/acme", "mail-certs:/etc/ssl/mail", "/var/run/docker.sock:/var/run/docker.sock",
			bind(`/etc/my "own" $$certs`, `/host/etc/my "own" $$certs`), bind("/etc/ssl/private", "/host/etc/ssl/private")},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("cert-extractor:\n got %+v\nwant %+v", got, want)
	}
	// Traefik reads it from a volume it had before, so an update needn't recreate it.
	const inTraefik = "/var/traefik/acme/custom/"
	wantTLS := map[string]any{"certificates": []any{map[string]any{
		"certFile": inTraefik + "fullchain.pem", "keyFile": inTraefik + "privkey.pem"}}}
	if !reflect.DeepEqual(traefik["tls"], wantTLS) || traefik["http"] == nil {
		t.Errorf("traefik/dynamic.yml: tls = %v", traefik["tls"])
	}

	letsEncrypt, traefik := render(config.TLSConfig{Provider: "letsencrypt", Email: "admin@example.com", CertPath: "/etc/vectis/tls/fullchain.pem"})
	uses("switching to it", func(*config.TLSConfig) {}, false)
	got = letsEncrypt["cert-extractor"]
	if got.Entrypoint != nil || len(got.Volumes) != 3 || got.Volumes[0] != "traefik-acme:/var/traefik/acme:ro" || !strings.HasPrefix(got.Command[0], "--acme-json=") {
		t.Errorf("cert-extractor for Let's Encrypt: %+v", got)
	}
	if traefik["tls"] != nil {
		t.Errorf("traefik/dynamic.yml for Let's Encrypt: tls = %v", traefik["tls"])
	}
	if !reflect.DeepEqual(services["traefik"], letsEncrypt["traefik"]) {
		t.Error("Traefik's container differs between the two")
	}

	if services, _ := render(config.TLSConfig{}); services["cert-extractor"].Command != nil {
		t.Error("without a provider there is no certificate to extract")
	}
}
