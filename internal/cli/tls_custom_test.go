package cli

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/Veltara-Works/vectis/internal/config"
)

func TestCheckOwnCert(t *testing.T) {
	now, day := time.Now(), 24*time.Hour
	dir := t.TempDir()
	at := func(parts ...string) string { return filepath.Join(append([]string{dir}, parts...)...) }
	put := func(content string, parts ...string) string {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(at(parts...)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(at(parts...), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return at(parts...)
	}
	link := func(target string, parts ...string) string {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(at(parts...)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, at(parts...)); err != nil {
			t.Fatal(err)
		}
		return at(parts...)
	}

	newKey := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	caKey, key := newKey(), newKey()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"}, NotBefore: now.Add(-day), NotAfter: now.Add(365 * day), IsCA: true, BasicConstraintsValid: true}
	certPEM := func(tmpl, parent *x509.Certificate, pub *ecdsa.PublicKey, signer *ecdsa.PrivateKey) string {
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	caPEM := certPEM(ca, ca, &caKey.PublicKey, caKey)
	cert := func(host string, left time.Duration) string {
		return certPEM(&x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host}, NotBefore: now.Add(-100 * day), NotAfter: now.Add(left)}, ca, &key.PublicKey, caKey)
	}
	nameless := certPEM(&x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "mail.example.com"}, NotBefore: now.Add(-day), NotAfter: now.Add(90 * day)}, ca, &key.PublicKey, caKey)
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))

	const host = "mail.example.com"
	good := cert(host, 90*day) + caPEM
	goodCert, goodKey := put(good, "tls", "fullchain.pem"), put(keyPEM, "tls", "privkey.pem")
	// As certbot leaves it.
	put(good, "le", "archive", host, "fullchain1.pem")
	put(keyPEM, "le", "archive", host, "privkey1.pem")
	leCert := link("../../archive/"+host+"/fullchain1.pem", "le", "live", host, "fullchain.pem")
	leKey := link("../../archive/"+host+"/privkey1.pem", "le", "live", host, "privkey.pem")

	for _, c := range []struct {
		name, cert, key string
		err, warn       string // "field: part of the message"; empty for none
	}{
		{"good", goodCert, goodKey, "", ""},
		{"certbot", leCert, leKey, "", ""},
		{"a linked folder", filepath.Join(link(at("tls"), "linked"), "fullchain.pem"), goodKey, "", ""},
		{"nothing set", "", "", "tls.cert_path: required", ""},
		{"no key set", goodCert, "", "tls.key_path: required", ""},
		{"not a full path", "tls/fullchain.pem", goodKey, "tls.cert_path: must be a full path", ""},
		{"missing", at("tls", "none.pem"), goodKey, "tls.cert_path: " + at("tls", "none.pem") + " doesn't exist", ""},
		{"a folder", at("tls"), goodKey, "tls.cert_path: " + at("tls") + " is a folder", ""},
		{"link to certbot's file", link(leCert, "own", "fullchain.pem"), goodKey, "tls.cert_path: is a link to " + leCert, ""},
		{"link out of the folder", link("../tls/fullchain.pem", "own", "relative.pem"), goodKey, "tls.cert_path: leads out of " + at("own"), ""},
		{"key instead of the certificate", goodKey, goodKey, "tls.cert_path: there is no certificate", ""},
		{"certificate instead of the key", goodCert, goodCert, "tls.key_path: there is no private key", ""},
		{"wrong order", put(caPEM+cert(host, 90*day), "tls", "order.pem"), goodKey, "tls.key_path: the key doesn't fit", ""},
		{"expired", put(cert(host, -day)+caPEM, "tls", "expired.pem"), goodKey, "tls.cert_path: the certificate expired on", ""},
		{"expires soon", put(cert(host, 9*day)+caPEM, "tls", "soon.pem"), goodKey, "", "tls.cert_path: the certificate expires on"},
		{"another name", put(cert("www.example.net", 90*day)+caPEM, "tls", "name.pem"), goodKey, "", "tls.cert_path: the certificate is for www.example.net, not for " + host + ": web can't use it"},
		{"no alternative names", put(nameless+caPEM, "tls", "nameless.pem"), goodKey, "", "tls.cert_path: the certificate has no alternative names"},
		{"no intermediate", put(cert(host, 90*day), "tls", "alone.pem"), goodKey, "", "tls.cert_path: the file holds only the server's own certificate"},
	} {
		cfg := validConfig()
		cfg.Hostname, cfg.TLS = host, config.TLSConfig{Provider: "custom", CertPath: c.cert, KeyPath: c.key}
		errs, warns := checkOwnCert(&cfg, now)
		check := func(kind string, got []validateError, want string) {
			if (want == "") != (len(got) == 0) || want != "" && !strings.HasPrefix(got[0].Field+": "+got[0].Message, want) {
				t.Errorf("%s: %s %v, want %q", c.name, kind, got, want)
			}
		}
		check("errors", errs, c.err)
		check("warnings", warns, c.warn)
	}

	// An expired certificate stops a switch to it, but no other change later on.
	cfg := validConfig()
	cfg.Hostname, cfg.TLS = host, config.TLSConfig{Provider: "custom", CertPath: at("tls", "expired.pem"), KeyPath: goodKey}
	cmd, stderr := &cobra.Command{}, &strings.Builder{}
	cmd.Flags().String("config-dir", dir, "")
	cmd.SetErr(stderr)
	if errs := blockingCertErrors(cmd, &cfg); len(errs) != 1 || stderr.Len() != 0 {
		t.Errorf("not in use yet: %v, printed %q", errs, stderr)
	}
	put("services:\n  cert-extractor:\n    command: [--cert, /host"+cfg.TLS.CertPath+", --key, /host"+goodKey+"]\n", composeRelPath)
	if errs := blockingCertErrors(cmd, &cfg); errs != nil || !strings.HasPrefix(stderr.String(), "Warning: tls.cert_path: the certificate expired on ") {
		t.Errorf("in use: %v, printed %q", errs, stderr)
	}

	cfg = validConfig() // Let's Encrypt
	cfg.TLS.CertPath = "/none"
	if errs, warns := checkOwnCert(&cfg, now); errs != nil || warns != nil {
		t.Errorf("Let's Encrypt: %v, %v", errs, warns)
	}
}
