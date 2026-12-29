package config

import (
	"slices"
	"testing"
)

func TestCertFolders(t *testing.T) {
	for _, c := range []struct {
		cert, key string
		want      []string
	}{
		{"/etc/vectis/tls/fullchain.pem", "/etc/vectis/tls/privkey.pem", []string{"/etc/vectis/tls"}},
		{"/etc/ssl/certs/mail.pem", "/etc/ssl/private/mail.key", []string{"/etc/ssl/certs", "/etc/ssl/private"}},
		// Certbot: links from live/<name>/ into archive/<name>/.
		{"/etc/letsencrypt/live/mail.example.com/fullchain.pem", "/etc/letsencrypt/live/mail.example.com/privkey.pem", []string{"/etc/letsencrypt"}},
		{"/srv/certs/mail.pem", "/srv/certs/private/mail.key", []string{"/srv/certs"}},
		{"/srv/certs/public/mail.pem", "/srv/certs/mail.key", []string{"/srv/certs"}},
		{"/srv/certs/mail.pem", "/srv/certs-old/mail.key", []string{"/srv/certs", "/srv/certs-old"}},
		{"/srv/a/../certs/mail.pem", "/srv/certs//mail.key", []string{"/srv/certs"}},
		{"/mail.pem", "/mail.key", []string{"/"}},
		{"certs/mail.pem", "", nil}, // refused by config validate; nothing to mount
	} {
		if got := (TLSConfig{CertPath: c.cert, KeyPath: c.key}).CertFolders(); !slices.Equal(got, c.want) {
			t.Errorf("%s, %s: got %q, want %q", c.cert, c.key, got, c.want)
		}
	}

	if got := (TLSConfig{}).InExtractor("/srv/a/../certs/mail.pem"); got != "/host/srv/certs/mail.pem" {
		t.Errorf("InExtractor = %q", got)
	}
	if got := (TLSConfig{}).InExtractor(""); got != "" {
		t.Errorf("InExtractor of nothing = %q", got)
	}
}
