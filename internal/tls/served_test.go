package tls

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

// serve runs a TLS listener with one certificate. With a greeting it behaves like
// a mail service: it greets, and reports the client's next line on the channel.
// The pool is for a client that trusts the certificate.
func serve(t *testing.T, tmpl x509.Certificate, greeting string) (Listener, *x509.CertPool, <-chan string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl.SerialNumber = big.NewInt(1)
	tmpl.BasicConstraintsValid = true
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	said := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		if greeting != "" {
			_, _ = conn.Write([]byte(greeting))
		} else if err := conn.(*tls.Conn).Handshake(); err != nil {
			return
		}
		line, _ := bufio.NewReader(conn).ReadString('\n')
		said <- line
	}()
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return Listener{Name: "smtp", Addr: ln.Addr().String()}, pool, said
}

func TestFetchServedCert(t *testing.T) {
	now := time.Now()
	const host = "mail.example.com"
	tests := []struct {
		name          string
		cert          x509.Certificate
		wantDays      int
		wantTemporary bool
		wantExpired   bool
		wantUntrusted string // how the reason starts
	}{
		{name: "real certificate", wantDays: 62, wantUntrusted: "certificate signed by unknown authority",
			cert: x509.Certificate{Subject: pkix.Name{CommonName: host}, DNSNames: []string{host}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(62*24*time.Hour + time.Hour)}},
		{name: "for another name", wantDays: 62, wantUntrusted: "certificate is valid for other.example.com, not " + host,
			cert: x509.Certificate{Subject: pkix.Name{CommonName: "other.example.com"}, DNSNames: []string{"other.example.com"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(62*24*time.Hour + time.Hour)}},
		{name: "expired", wantDays: -2, wantExpired: true, wantUntrusted: "certificate has expired",
			cert: x509.Certificate{Subject: pkix.Name{CommonName: host}, DNSNames: []string{host}, NotBefore: now.Add(-90 * 24 * time.Hour), NotAfter: now.Add(-50 * time.Hour)}},
		{name: "Traefik's default", wantDays: 364, wantTemporary: true, wantUntrusted: "certificate is not valid for any names",
			cert: x509.Certificate{Subject: pkix.Name{CommonName: "TRAEFIK DEFAULT CERT"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(365*24*time.Hour - time.Hour)}},
		{name: "our placeholder", wantDays: 6, wantTemporary: true, wantUntrusted: "certificate signed by unknown authority",
			cert: x509.Certificate{Subject: pkix.Name{CommonName: host, Organization: []string{placeholderOrg + " — awaiting Let's Encrypt"}}, DNSNames: []string{host}, NotBefore: now, NotAfter: now.Add(7*24*time.Hour - time.Hour)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l, _, _ := serve(t, tt.cert, "")
			got, err := FetchServedCert(t.Context(), l, host)
			if err != nil {
				t.Fatal(err)
			}
			if got.DaysLeft != tt.wantDays || got.Temporary != tt.wantTemporary || got.IsExpired != tt.wantExpired {
				t.Errorf("days %d, temporary %v, expired %v; want %d, %v, %v",
					got.DaysLeft, got.Temporary, got.IsExpired, tt.wantDays, tt.wantTemporary, tt.wantExpired)
			}
			if !strings.HasPrefix(got.Untrusted, tt.wantUntrusted) {
				t.Errorf("reason %q, want %q", got.Untrusted, tt.wantUntrusted)
			}
		})
	}
}

// The certificate can be trusted, so the connection stays open for a goodbye.
func TestFetchServedCertLeavesPolitely(t *testing.T) {
	const host = "mail.example.com"
	cert := x509.Certificate{Subject: pkix.Name{CommonName: host}, DNSNames: []string{host}, NotAfter: time.Now().Add(49 * time.Hour)}
	l, pool, said := serve(t, cert, "220 mail.example.com ESMTP\r\n")
	l.bye = "QUIT\r\n"
	got, err := fetchServedCert(t.Context(), l, &tls.Config{ServerName: host, RootCAs: pool})
	if err != nil {
		t.Fatal(err)
	}
	if got.Untrusted != "" || got.DaysLeft != 2 {
		t.Errorf("untrusted %q, days %d; want trusted, 2", got.Untrusted, got.DaysLeft)
	}
	select {
	case got := <-said:
		if got != "QUIT\r\n" {
			t.Errorf("after the greeting: %q, want QUIT", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no answer to the greeting")
	}
}

func TestFetchServedCertNoAnswer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	if _, err := FetchServedCert(t.Context(), Listener{Addr: addr}, "x"); err == nil {
		t.Error("nothing listens there: want an error")
	}
	// A service that accepts the connection and then says nothing.
	ln, err = net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := FetchServedCert(ctx, Listener{Addr: ln.Addr().String()}, "x"); err == nil || time.Since(start) > 3*time.Second {
		t.Errorf("a silent service: err %v after %s, want a quick error", err, time.Since(start))
	}
}

func TestExpiresSoon(t *testing.T) {
	now := time.Now()
	day := 24 * time.Hour
	tests := []struct {
		name           string
		lifetime, left time.Duration
		want           bool
	}{
		{"90 days, 15 left", 90 * day, 15 * day, false},
		{"90 days, 14 left", 90 * day, 14 * day, true},
		{"expired", 90 * day, -day, true},
		{"six days, 4 left", 6 * day, 4 * day, false},
		{"six days, 2 left", 6 * day, 2 * day, true},
	}
	for _, tt := range tests {
		c := CertInfo{NotBefore: now.Add(tt.left - tt.lifetime), NotAfter: now.Add(tt.left)}
		if got := c.ExpiresSoon(now, 14); got != tt.want {
			t.Errorf("%s: %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestListeners(t *testing.T) {
	var got []string
	for _, l := range Listeners("web", "smtp", "imap") {
		got = append(got, l.Name+"="+l.Addr+"/"+l.Port())
	}
	if want := "web=web:443/443 smtp=smtp:465/465 imap=imap:993/993"; strings.Join(got, " ") != want {
		t.Errorf("got %v, want %s", got, want)
	}
}
