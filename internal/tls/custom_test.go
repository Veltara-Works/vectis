package tls

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io/fs"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// issue returns a certificate for mail.example.com and its key as PEM.
func issue(t *testing.T, from, to time.Time) (cert, key string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "mail.example.com"}, DNSNames: []string{"mail.example.com"}, NotBefore: from, NotAfter: to}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kder, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}))
}

func write(t *testing.T, file, content string) string {
	t.Helper()
	if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return file
}

func TestReadPair(t *testing.T) {
	now := time.Now()
	cert, key := issue(t, now.Add(-time.Hour), now.Add(time.Hour))
	other, otherKey := issue(t, now.Add(-time.Hour), now.Add(time.Hour))
	dir := t.TempDir()
	read := func(c, k string) (*Pair, error) {
		return ReadPair(write(t, filepath.Join(dir, "c"), c), write(t, filepath.Join(dir, "k"), k))
	}

	p, err := read("subject=mail\n"+cert+other, "Bag Attributes\n"+key)
	if err != nil {
		t.Fatal(err)
	}
	if string(p.Cert) != cert+other || string(p.Key) != key || p.Certs != 2 || p.Leaf.Subject.CommonName != "mail.example.com" {
		t.Errorf("pair = %d certificates for %s, or it kept text from around the PEM blocks", p.Certs, p.Leaf.Subject.CommonName)
	}
	// One file with both: the key must not end up in the file everybody may read.
	p, err = read(key+cert, key+cert)
	if err != nil {
		t.Fatal(err)
	}
	if string(p.Cert) != cert || string(p.Key) != key {
		t.Error("certificate and key from one file were not separated")
	}

	for name, c := range map[string]struct {
		cert, key string
		inKey     bool
		want      string
	}{
		"key of another certificate": {cert, otherKey, true, "doesn't fit"},
		"wrong order":                {other + cert, key, true, "the server's own certificate comes first"},
		"no certificate":             {key, key, false, "no certificate"},
		"broken certificate":         {strings.Replace(cert, "MII", "AAA", 1), key, false, "can't be read"},
		"no key":                     {cert, cert, true, "no private key"},
		"key with a passphrase":      {cert, "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n", true, "passphrase"},
	} {
		_, err := read(c.cert, c.key)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
			continue
		}
		if got := errors.As(err, &KeyError{}); got != c.inKey {
			t.Errorf("%s: problem with the key = %v", name, got)
		}
	}
	if _, err := ReadPair(write(t, filepath.Join(dir, "c"), cert), filepath.Join(dir, "none")); !errors.Is(err, fs.ErrNotExist) || !errors.As(err, &KeyError{}) {
		t.Errorf("missing key: %v", err)
	}
}

func TestWatchCustom(t *testing.T) {
	day := 24 * time.Hour
	now := time.Now()
	src, mail, web := t.TempDir(), t.TempDir(), filepath.Join(t.TempDir(), "custom")
	certFile, keyFile := filepath.Join(src, "fullchain.pem"), filepath.Join(src, "privkey.pem")
	put := func(cert, key string) { write(t, certFile, cert); write(t, keyFile, key) }

	var logs bytes.Buffer
	var loads []string
	down := map[string]bool{}
	start := func() *customWatcher {
		return &customWatcher{
			CustomOptions: CustomOptions{CertFile: certFile, KeyFile: keyFile, Hostname: "mail.example.com", MailDir: mail, WebDir: web,
				Postfix: "p", Dovecot: "d", Traefik: "t", Logger: slog.New(slog.NewTextHandler(&logs, nil))},
			now: func() time.Time { return now },
			load: func(_ context.Context, _ *slog.Logger, _, container string) error {
				if down[container] {
					return errors.New("not running")
				}
				loads = append(loads, container)
				return nil
			},
		}
	}
	w := start()
	pass := func(n int) []string {
		loads = nil
		for range n {
			w.pass(t.Context())
		}
		return loads
	}
	expect := func(what string, got, want []string) {
		t.Helper()
		if !slices.Equal(got, want) {
			t.Errorf("%s: loaded by %v, want %v", what, got, want)
		}
	}
	served := func(what, cert, key string) {
		t.Helper()
		for _, dir := range []string{mail, web} {
			c, _ := os.ReadFile(filepath.Join(dir, "fullchain.pem"))
			k, _ := os.ReadFile(filepath.Join(dir, "privkey.pem"))
			if string(c) != cert || string(k) != key {
				t.Errorf("%s: %s doesn't hold the expected certificate", what, dir)
			}
		}
	}

	// Nothing there yet: a temporary certificate, so that Dovecot can start.
	expect("no files", pass(3), nil)
	info, err := ReadCertInfo(filepath.Join(mail, "fullchain.pem"))
	if err != nil || !info.Temporary {
		t.Fatalf("placeholder: %+v, %v", info, err)
	}
	if n := strings.Count(logs.String(), "can't be used"); n != 1 {
		t.Errorf("missing files were logged %d times in three looks, want once", n)
	}

	cert1, key1 := issue(t, now.Add(-day), now.Add(90*day))
	put(cert1, key1)
	down["d"] = true // waits for its first certificate
	expect("first certificate", pass(1), []string{"p", "t"})
	served("first certificate", cert1, key1)
	expect("Dovecot still down", pass(2), nil)
	down["d"] = false
	expect("Dovecot up", pass(3), []string{"d"})
	if fi, err := os.Stat(filepath.Join(web, "privkey.pem")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("the key's mode: %v, %v", fi.Mode(), err)
	}

	w = start()
	expect("container restarted", pass(2), nil)

	// Renewals that went wrong leave everything as it is.
	cert2, key2 := issue(t, now.Add(-day), now.Add(180*day))
	expired, expiredKey := issue(t, now.Add(-90*day), now.Add(-day))
	early, earlyKey := issue(t, now.Add(day), now.Add(90*day))
	for what, pair := range map[string][2]string{
		"only the certificate replaced": {cert2, key1}, "expired": {expired, expiredKey}, "not valid yet": {early, earlyKey}, "empty": {"", ""},
	} {
		put(pair[0], pair[1])
		expect(what, pass(2), nil)
		served(what, cert1, key1)
	}

	put(cert2, key2)
	down["t"] = true
	expect("renewed", pass(1), []string{"p", "d"})
	served("renewed", cert2, key2)
	// Restarted in the middle: all of them load it again, rather than one never.
	w = start()
	down["t"] = false
	expect("restarted before Traefik had it", pass(2), []string{"p", "d", "t"})

	// Somebody switched to Let's Encrypt and back: the mail services have another
	// certificate, though Traefik's copy is still the right one.
	write(t, filepath.Join(mail, "fullchain.pem"), cert1)
	write(t, filepath.Join(mail, "privkey.pem"), key1)
	w = start()
	expect("back from another provider", pass(2), []string{"p", "d", "t"})
	served("back from another provider", cert2, key2)
}

func TestWritePairStopsAtTheFirstError(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "privkey.pem"), "old key")
	if err := os.MkdirAll(filepath.Join(dir, "fullchain.pem", "in the way"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := writePair(dir, &Pair{Cert: []byte("new certificate"), Key: []byte("new key")}); err == nil {
		t.Error("no error")
	}
	if key, _ := os.ReadFile(filepath.Join(dir, "privkey.pem")); string(key) != "old key" {
		t.Error("the key was replaced, but not its certificate")
	}
}
