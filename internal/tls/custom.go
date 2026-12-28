package tls

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Pair is a certificate and its private key as PEM, without anything else that
// was in the files.
type Pair struct {
	Cert, Key []byte
	Leaf      *x509.Certificate
	Certs     int // certificates in the file: the server's own and intermediate ones
}

// KeyError is a problem with the key file rather than the certificate.
type KeyError struct{ error }

func (e KeyError) Unwrap() error { return e.error }

// ReadPair reads a certificate and its key and checks that they belong together.
func ReadPair(certFile, keyFile string) (*Pair, error) {
	certData, err := os.ReadFile(certFile)
	if err != nil {
		return nil, err
	}
	p := &Pair{Cert: pemBlocks(certData, func(t string) bool { return t == "CERTIFICATE" })}
	p.Certs = bytes.Count(p.Cert, []byte("-----BEGIN "))
	block, _ := pem.Decode(p.Cert)
	if block == nil {
		return nil, errors.New("there is no certificate in PEM format in the file")
	}
	if p.Leaf, err = x509.ParseCertificate(block.Bytes); err != nil {
		return nil, fmt.Errorf("the certificate can't be read: %w", err)
	}

	keyData, err := os.ReadFile(keyFile)
	if err != nil {
		return nil, KeyError{err}
	}
	if bytes.Contains(keyData, []byte("ENCRYPTED")) {
		return nil, KeyError{errors.New("the key is protected with a passphrase; the server needs it without one")}
	}
	p.Key = pemBlocks(keyData, func(t string) bool { return strings.HasSuffix(t, "PRIVATE KEY") })
	if len(p.Key) == 0 {
		return nil, KeyError{errors.New("there is no private key in PEM format in the file")}
	}
	if _, err := tls.X509KeyPair(p.Cert, p.Key); err != nil {
		return nil, KeyError{fmt.Errorf("the key doesn't fit the first certificate in the certificate file (%s): the server's own certificate comes first, then the intermediate ones", strings.TrimPrefix(err.Error(), "tls: "))}
	}
	return p, nil
}

// pemBlocks returns the PEM blocks whose type passes, without headers or text
// around them. A file may hold the certificate and the key.
func pemBlocks(data []byte, pass func(blockType string) bool) []byte {
	var out bytes.Buffer
	for {
		var block *pem.Block
		if block, data = pem.Decode(data); block == nil {
			return out.Bytes()
		}
		if pass(block.Type) {
			_ = pem.Encode(&out, &pem.Block{Type: block.Type, Bytes: block.Bytes})
		}
	}
}

// CheckDates returns an error unless the certificate is valid at now.
func (p *Pair) CheckDates(now time.Time) error {
	const day = "2 January 2006"
	if now.Before(p.Leaf.NotBefore) {
		return fmt.Errorf("the certificate is not valid before %s", p.Leaf.NotBefore.UTC().Format(day))
	}
	if !now.Before(p.Leaf.NotAfter) {
		return fmt.Errorf("the certificate expired on %s", p.Leaf.NotAfter.UTC().Format(day))
	}
	return nil
}

// Info describes the certificate.
func (p *Pair) Info(now time.Time) CertInfo { return certInfo(p.Leaf, now) }

// CustomOptions says where the operator's certificate is and who needs it.
type CustomOptions struct {
	CertFile, KeyFile         string
	Hostname                  string // for the placeholder
	MailDir                   string // where Postfix and Dovecot read the certificate
	WebDir                    string // where Traefik reads it
	Postfix, Dovecot, Traefik string // container names
	PollInterval              time.Duration
	Logger                    *slog.Logger
}

const (
	customPollInterval = 30 * time.Second
	// customRetryInterval applies while a service hasn't loaded the certificate
	// yet: Dovecot, for one, can only start once there is one.
	customRetryInterval = 5 * time.Second
	// loadedFile in WebDir holds the hash of the certificate that every service has
	// loaded, so a restart of this container doesn't reload them, and one in the
	// middle of a change does.
	loadedFile = ".loaded"
)

// WatchCustom keeps web, SMTP and IMAP on the certificate of tls.provider custom:
// it copies it to where they read it, now and whenever the files change, and makes
// them load it. A certificate that can't work (unreadable, expired, key of another
// one) isn't copied, so after a bad renewal the server keeps the one it has.
func WatchCustom(ctx context.Context, opts CustomOptions) error {
	if opts.PollInterval <= 0 {
		opts.PollInterval = customPollInterval
	}
	w := &customWatcher{CustomOptions: opts, now: time.Now, load: loadInContainer}
	w.Logger.Info("watching your certificate", "cert", opts.CertFile, "key", opts.KeyFile, "poll_interval", opts.PollInterval.String())
	for {
		w.pass(ctx)
		wait := opts.PollInterval
		if len(w.pending) > 0 {
			wait = min(wait, customRetryInterval)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
	}
}

type customWatcher struct {
	CustomOptions
	now  func() time.Time
	load func(ctx context.Context, log *slog.Logger, service, container string) error

	hash     string      // of the certificate that is being loaded
	pending  [][2]string // service and container still to load it
	problem  string      // why the files can't be used
	problems int         // passes in a row with that problem
}

func (w *customWatcher) pass(ctx context.Context) {
	pair, err := ReadPair(w.CertFile, w.KeyFile)
	if err == nil {
		err = pair.CheckDates(w.now())
	}
	if err != nil {
		w.unusable(err)
		return
	}
	if w.problems > 1 {
		w.Logger.Info("your certificate can be used now")
	}
	w.problem, w.problems = "", 0

	if hash := hashBytes(pair.Cert, pair.Key); hash != w.hash {
		if w.inUse(hash) {
			w.hash = hash
			w.Logger.Info("your certificate is in use", "expires", pair.Leaf.NotAfter.UTC().Format(time.DateOnly))
			return
		}
		for _, dir := range []string{w.MailDir, w.WebDir} {
			if err := writePair(dir, pair); err != nil {
				w.Logger.Error("your certificate could not be copied", "dir", dir, "error", err)
				return
			}
		}
		w.hash = hash
		w.pending = [][2]string{{"postfix", w.Postfix}, {"dovecot", w.Dovecot}, {"traefik", w.Traefik}}
		w.Logger.Info("your certificate was copied", "subject", pair.Leaf.Subject.CommonName, "expires", pair.Leaf.NotAfter.UTC().Format(time.DateOnly))
	}
	if len(w.pending) == 0 {
		return
	}

	var failed [][2]string
	for _, s := range w.pending {
		if err := w.load(ctx, w.Logger, s[0], s[1]); err != nil {
			w.Logger.Warn("a service has not loaded your certificate yet; trying again", "container", s[1], "error", err)
			failed = append(failed, s)
			continue
		}
		w.Logger.Info("your certificate was loaded", "container", s[1])
	}
	if w.pending = failed; len(failed) > 0 {
		return
	}
	if err := writeAtomic(filepath.Join(w.WebDir, loadedFile), []byte(w.hash), 0o600); err != nil {
		w.Logger.Warn("could not note that your certificate is loaded; the services load it again after a restart", "error", err)
	}
}

// unusable reports why the files can't be used. The first time says nothing: they
// may be in the middle of being replaced.
func (w *customWatcher) unusable(err error) {
	if err.Error() != w.problem {
		w.problem, w.problems = err.Error(), 0
	}
	w.problems++
	if w.problems == 2 || w.problems%warnEveryPolls == 0 {
		w.Logger.Warn("your certificate can't be used; the server keeps the one it has", "problem", w.problem)
	}
	// Dovecot doesn't start without any certificate.
	if err := maybeWritePlaceholder(ExtractOptions{OutDir: w.MailDir, Hostname: w.Hostname}, w.Logger); err != nil {
		w.Logger.Warn("placeholder cert write failed", "error", err)
	}
}

// inUse reports whether the services have loaded the certificate with this hash.
func (w *customWatcher) inUse(hash string) bool {
	for _, dir := range []string{w.MailDir, w.WebDir} {
		if h, err := hashExistingFiles(filepath.Join(dir, "fullchain.pem"), filepath.Join(dir, "privkey.pem")); err != nil || h != hash {
			return false
		}
	}
	loaded, err := os.ReadFile(filepath.Join(w.WebDir, loadedFile))
	return err == nil && string(loaded) == hash
}

// writePair writes the files the services read. See Extract for why not as one. It
// stops at the first error, so a full disk leaves the old pair as it is.
func writePair(dir string, p *Pair) error {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	if err := writeAtomic(filepath.Join(dir, "fullchain.pem"), p.Cert, 0o644); err != nil {
		return err
	}
	if err := writeAtomic(filepath.Join(dir, "cert.pem"), p.Cert, 0o644); err != nil {
		return err
	}
	return writeAtomic(filepath.Join(dir, "privkey.pem"), p.Key, 0o600)
}

// loadInContainer makes a service load the certificate it finds on disk. Traefik
// doesn't notice a changed certificate file, so it is restarted. That also brings
// in its new settings after an update, which replaces dynamic.yml but leaves the
// container on the old file.
func loadInContainer(ctx context.Context, log *slog.Logger, service, container string) error {
	switch service {
	case "postfix":
		return reloadMailService(ctx, log, container, "postfix", "reload")
	case "dovecot":
		return reloadMailService(ctx, log, container, "doveadm", "reload")
	}
	ctx, cancel := context.WithTimeout(ctx, 2*dockerCmdTimeout)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "docker", "restart", container).CombinedOutput(); err != nil {
		return fmt.Errorf("docker restart: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
