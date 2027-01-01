package api

import (
	"context"
	"net"
	"strings"
	"testing"
)

type fakeZones struct {
	zones, hosts string
	failing      bool // unknown names can't be looked up
}

func (f fakeZones) has(list, name string) error {
	if strings.Contains(" "+list+" ", " "+strings.TrimSuffix(name, ".")+" ") {
		return nil
	}
	return &net.DNSError{Err: "no such host", IsNotFound: !f.failing}
}

func (f fakeZones) LookupNS(_ context.Context, name string) ([]*net.NS, error) {
	return []*net.NS{{Host: "ns1.example.net."}}, f.has(f.zones, name)
}

func (f fakeZones) LookupHost(_ context.Context, name string) ([]string, error) {
	return []string{"192.0.2.1"}, f.has(f.hosts, name)
}

func TestSetHosts(t *testing.T) {
	for _, tc := range []struct {
		name, domain, server string
		dns                  fakeZones
		apex, dkim, spf      string // "host zone"
	}{
		{"a domain of its own", "example.com", "mail.server.net", fakeZones{zones: "example.com server.net", hosts: "mail.server.net"},
			"@ example.com", "s1._domainkey example.com", "mail server.net"},
		{"a subdomain in the server's zone", "team.example.com.au", "mail.example.com.au", fakeZones{zones: "example.com.au com.au", hosts: "mail.example.com.au"},
			"team example.com.au", "s1._domainkey.team example.com.au", "mail example.com.au"},
		{"a subdomain with its own zone", "team.example.com", "mail.example.com", fakeZones{zones: "team.example.com example.com", hosts: "mail.example.com"},
			"@ team.example.com", "s1._domainkey team.example.com", "mail example.com"},
		{"a subdomain elsewhere", "team.other.com", "mail.server.net", fakeZones{zones: "other.com server.net", hosts: "mail.server.net"},
			" ", " ", "mail server.net"},
		{"a server name that isn't in the DNS yet", "new.com.au", "mail.new.com.au", fakeZones{zones: "com.au"}, " ", " ", " "},
		{"a subdomain below a zone of its own", "sub.dept.example.com", "mail.example.com", fakeZones{zones: "dept.example.com example.com", hosts: "mail.example.com"},
			"sub dept.example.com", "s1._domainkey.sub dept.example.com", "mail example.com"},
		{"failing lookups", "team.example.com", "mail.example.com", fakeZones{zones: "example.com", hosts: "mail.example.com", failing: true}, " ", " ", " "},
		{"no answers", "example.com", "mail.example.com", fakeZones{}, " ", " ", " "},
	} {
		records := []dnsRecord{{ID: "mx", Name: tc.domain}, {ID: "dkim", Name: "s1._domainkey." + tc.domain}, {ID: "server_spf", Name: tc.server}}
		setHosts(context.Background(), tc.dns, records, tc.domain, tc.server)
		for i, want := range []string{tc.apex, tc.dkim, tc.spf} {
			if got := records[i].Host + " " + records[i].Zone; got != want {
				t.Errorf("%s: %s: got %q, want %q", tc.name, records[i].Name, got, want)
			}
		}
	}
}
