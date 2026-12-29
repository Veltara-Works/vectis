package tls

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// servedTimeout bounds one look at a listener.
const servedTimeout = 5 * time.Second

// placeholderOrg starts the organisation of our own temporary certificates.
const placeholderOrg = "VECTIS PLACEHOLDER"

// Listener is a TLS port that browsers or mail apps connect to.
type Listener struct {
	Name string // "web", "smtp" or "imap"
	Addr string // host:port
	bye  string // ends the session after the greeting; "" if the protocol has no greeting
}

// Port returns the listener's port number.
func (l Listener) Port() string {
	_, port, _ := net.SplitHostPort(l.Addr)
	return port
}

// Listeners returns the stack's TLS ports on the given hosts.
func Listeners(web, smtp, imap string) []Listener {
	return []Listener{
		{Name: "web", Addr: net.JoinHostPort(web, "443")},
		{Name: "smtp", Addr: net.JoinHostPort(smtp, "465"), bye: "QUIT\r\n"},
		{Name: "imap", Addr: net.JoinHostPort(imap, "993"), bye: "a LOGOUT\r\n"},
	}
}

// ServedCert is the certificate a running service presents.
type ServedCert struct {
	CertInfo
	// Untrusted says why this machine wouldn't accept the certificate for the
	// hostname, for example an unknown issuer or another name. Empty if it would.
	Untrusted string `json:"untrusted,omitempty"`
}

// FetchServedCert connects to l like a client that wants hostname and returns
// the certificate it gets. This shows what a file can't: whether the service has
// loaded a renewed certificate.
func FetchServedCert(ctx context.Context, l Listener, hostname string) (*ServedCert, error) {
	return fetchServedCert(ctx, l, &tls.Config{ServerName: hostname})
}

func fetchServedCert(ctx context.Context, l Listener, cfg *tls.Config) (*ServedCert, error) {
	ctx, cancel := context.WithTimeout(ctx, servedTimeout)
	defer cancel()
	d := tls.Dialer{Config: cfg}
	conn, err := d.DialContext(ctx, "tcp", l.Addr)
	var refused *tls.CertificateVerificationError
	if errors.As(err, &refused) && len(refused.UnverifiedCertificates) > 0 {
		return &ServedCert{CertInfo: certInfo(refused.UnverifiedCertificates[0], time.Now()), Untrusted: reason(refused.Err)}, nil
	}
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	certs := conn.(*tls.Conn).ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return nil, fmt.Errorf("%s presented no certificate", l.Addr)
	}
	if l.bye != "" {
		// Leave politely, so the service doesn't log a broken connection.
		if dl, ok := ctx.Deadline(); ok {
			_ = conn.SetDeadline(dl)
		}
		if _, err := bufio.NewReader(conn).ReadString('\n'); err == nil {
			_, _ = conn.Write([]byte(l.bye))
		}
	}
	return &ServedCert{CertInfo: certInfo(certs[0], time.Now())}, nil
}

// reason says why a certificate was refused.
func reason(err error) string {
	var noRoots x509.SystemRootsError
	if errors.As(err, &noRoots) {
		return "" // without this machine's list of issuers there is nothing to say
	}
	return strings.TrimPrefix(err.Error(), "x509: ")
}

// isTemporary recognises the certificates that stand in while there is no real
// one: Traefik's built-in default and our placeholder.
func isTemporary(c *x509.Certificate) bool {
	if strings.Contains(strings.ToUpper(c.Issuer.CommonName), "TRAEFIK DEFAULT") {
		return true
	}
	for _, o := range c.Subject.Organization {
		if strings.HasPrefix(o, placeholderOrg) {
			return true
		}
	}
	return false
}
