package api

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/Veltara-Works/vectis/internal/monitor"
	vectistls "github.com/Veltara-Works/vectis/internal/tls"
)

func TestTLSHealthFrom(t *testing.T) {
	now := time.Now()
	const day = 24 * time.Hour
	cert := func(left time.Duration, temporary bool) *vectistls.ServedCert {
		return &vectistls.ServedCert{CertInfo: vectistls.CertInfo{Subject: "mail.example.com",
			NotBefore: now.Add(left - 90*day), NotAfter: now.Add(left + time.Hour), Temporary: temporary}}
	}
	results := func(web, smtp, imap *vectistls.ServedCert) (out []monitor.CertResult) {
		for i, l := range vectistls.Listeners("a", "b", "c") {
			r := monitor.CertResult{Listener: l, Cert: []*vectistls.ServedCert{web, smtp, imap}[i]}
			if r.Cert == nil {
				r.Err = errors.New("connection refused")
			}
			out = append(out, r)
		}
		return out
	}
	tests := []struct {
		name string
		in   []monitor.CertResult
		want string
	}{
		{"not looked yet", nil, `null`},
		{"nothing answered", results(nil, nil, nil), `null`},
		{"all good", results(cert(60*day, false), cert(60*day, false), cert(60*day, false)),
			`{"web":{"status":"valid","subject":"mail.example.com","days_left":60},"mail":{"status":"valid","subject":"mail.example.com","days_left":60}}`},
		{"mail shows the worse of its two", results(cert(60*day, false), cert(60*day, false), cert(9*day, false)),
			`{"web":{"status":"valid","subject":"mail.example.com","days_left":60},"mail":{"status":"expiring","subject":"mail.example.com","days_left":9}}`},
		{"expired is worse than temporary", results(nil, cert(-2*day, false), cert(6*day, true)),
			`{"mail":{"status":"expired","subject":"mail.example.com","days_left":-1}}`},
		{"temporary", results(cert(300*day, true), nil, nil),
			`{"web":{"status":"temporary","subject":"mail.example.com","days_left":300}}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := json.Marshal(tlsHealthFrom(tt.in, now))
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tt.want {
				t.Errorf("got  %s\nwant %s", got, tt.want)
			}
		})
	}
}
