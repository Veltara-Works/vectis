package api

import (
	"context"
	"net"
	"strings"
	"testing"
)

type fakeDNS struct {
	txt  map[string][]string
	host map[string][]string
	mx   map[string][]string
	down map[string]bool // names whose lookups time out
}

func (f fakeDNS) err(name string) error {
	if f.down[name] {
		return &net.DNSError{Err: "timeout", Name: name, IsTimeout: true}
	}
	return &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

func (f fakeDNS) LookupTXT(_ context.Context, name string) ([]string, error) {
	if v, ok := f.txt[name]; ok {
		return v, nil
	}
	return nil, f.err(name)
}

func (f fakeDNS) LookupHost(_ context.Context, name string) ([]string, error) {
	if v, ok := f.host[name]; ok {
		return v, nil
	}
	return nil, f.err(name)
}

func (f fakeDNS) LookupMX(_ context.Context, name string) ([]*net.MX, error) {
	var out []*net.MX
	for _, h := range f.mx[name] {
		out = append(out, &net.MX{Host: h + "."})
	}
	if out == nil {
		return nil, f.err(name)
	}
	return out, nil
}

// Receivers ignore every DMARC record at a name that has more than one.
func TestDMARCTagsDiscardsDuplicates(t *testing.T) {
	if got := dmarcTags([]string{"v=DMARC1; p=none", "v=DMARC1; p=reject"}); got != nil {
		t.Errorf("two records: got %v, want none", got)
	}
	if got := dmarcTags([]string{"unrelated=1; v=DMARC1; p=none", "v=DMARC1; p=reject"}); got["p"] != "reject" {
		t.Errorf("one real record: got %v, want p=reject", got)
	}
}

func TestCheckSystemMail(t *testing.T) {
	const host = "mail.example.com"
	const strictReject = "v=DMARC1; p=reject; adkim=s; aspf=s"
	tests := []struct {
		name        string
		hostname    string // default host
		spf         []string
		dmarc       map[string]string // name (without _dmarc.) → record
		signed      []string          // hosted domains with a published DKIM key
		unpublished string            // ... except this one
		stale       bool              // DNS has a different key
		addrs       []string          // default one public IPv4
		mx          map[string][]string
		down        []string
		wantStatus  string
		wantRecord  bool
		wantDetail  string
	}{
		{name: "hosted parent, relaxed DMARC", signed: []string{"example.com"},
			dmarc: map[string]string{"example.com": "v=DMARC1; p=reject"}, wantStatus: "pass", wantDetail: "DKIM"},
		{name: "unhosted, strict DMARC, no SPF",
			dmarc: map[string]string{"example.com": strictReject}, wantStatus: "fail", wantRecord: true, wantDetail: "p=reject"},
		{name: "unhosted, strict DMARC, SPF a", spf: []string{"v=spf1 a -all"},
			dmarc: map[string]string{"example.com": strictReject}, wantStatus: "pass", wantDetail: "SPF"},
		{name: "hosted parent, strict DKIM alignment", signed: []string{"example.com"},
			dmarc: map[string]string{"example.com": strictReject}, wantStatus: "fail", wantRecord: true},
		{name: "hostname itself hosted, strict", hostname: "example.com", signed: []string{"example.com"},
			dmarc: map[string]string{"example.com": strictReject}, wantStatus: "pass"},
		{name: "hosted sibling does not sign", signed: []string{"shop.example.com", "ample.com"},
			dmarc: map[string]string{"example.com": "v=DMARC1; p=quarantine"}, wantStatus: "fail", wantRecord: true},
		{name: "three-label parent signs", hostname: "mail.example.com.au", signed: []string{"example.com.au"},
			dmarc: map[string]string{"example.com.au": "v=DMARC1; p=reject"}, wantStatus: "pass", wantDetail: "DKIM"},
		{name: "hosted subdomain signs, its parent isn't hosted", hostname: "mx.eu.example.com", signed: []string{"eu.example.com"},
			dmarc: map[string]string{"example.com": "v=DMARC1; p=reject"}, wantStatus: "pass", wantDetail: "DKIM"},
		{name: "closest domain not published, registered one signs too", hostname: "mx.eu.example.com",
			signed: []string{"eu.example.com", "example.com"}, unpublished: "eu.example.com",
			dmarc: map[string]string{"example.com": "v=DMARC1; p=reject"}, wantStatus: "pass", wantDetail: "DKIM"},
		{name: "closest domain not published, a three-label parent is not certain", hostname: "mx.eu.example.com.au",
			signed: []string{"eu.example.com.au", "example.com.au"}, unpublished: "eu.example.com.au",
			dmarc: map[string]string{"example.com.au": "v=DMARC1; p=reject"}, wantStatus: "warn", wantRecord: true, wantDetail: "may be"},
		{name: "no DMARC, no SPF", wantStatus: "warn", wantRecord: true},
		{name: "sp overrides p for the hostname",
			dmarc: map[string]string{"example.com": "v=DMARC1; p=reject; sp=none"}, wantStatus: "warn", wantRecord: true},
		{name: "hostname record beats the parent's",
			dmarc:      map[string]string{host: "v=DMARC1; p=none; sp=reject", "example.com": strictReject},
			wantStatus: "warn", wantRecord: true},
		{name: "SPF for another address", spf: []string{"v=spf1 ip4:198.51.100.7 -all"},
			dmarc: map[string]string{"example.com": strictReject}, wantStatus: "fail", wantDetail: "already has an SPF record"},
		{name: "two SPF records", spf: []string{"v=spf1 a -all", "v=spf1 mx -all"},
			dmarc: map[string]string{"example.com": strictReject}, wantStatus: "fail", wantDetail: "already has an SPF record"},
		{name: "SPF range", spf: []string{"v=spf1 ip4:203.0.113.0/24 ~all"}, wantStatus: "pass"},
		{name: "SPF mx", spf: []string{"v=spf1 mx -all"}, mx: map[string][]string{host: {host}}, wantStatus: "pass"},
		{name: "SPF excludes the server first", spf: []string{"v=spf1 -a +all"}, wantStatus: "warn"},
		{name: "IPv6 address not covered", spf: []string{"v=spf1 ip4:203.0.113.5 -all"},
			addrs: []string{"203.0.113.5", "2001:db8::5"}, wantStatus: "warn"},
		{name: "SPF include is not guessed", spf: []string{"v=spf1 include:_spf.example.net -all"},
			dmarc: map[string]string{"example.com": strictReject}, wantStatus: "warn", wantDetail: "doesn't follow"},
		{name: "SPF matches but is invalid later on", spf: []string{"v=spf1 a ip4:not-an-ip -all"}, wantStatus: "warn", wantDetail: "invalid"},
		{name: "SPF over the ten-lookup limit", spf: []string{"v=spf1 a" + strings.Repeat(" a:x.example.net", 10) + " -all"}, wantStatus: "warn", wantDetail: "invalid"},
		{name: "SPF match before an include is fine", spf: []string{"v=spf1 a include:_spf.example.net a:other.example.net/28 -all"}, wantStatus: "pass"},
		{name: "DKIM key in DNS is stale", signed: []string{"example.com"}, stale: true,
			dmarc: map[string]string{"example.com": "v=DMARC1; p=reject"}, wantStatus: "fail", wantRecord: true},
		{name: "DKIM lookup down", signed: []string{"example.com"}, down: []string{"s1._domainkey.example.com"},
			dmarc: map[string]string{"example.com": "v=DMARC1; p=reject"}, wantStatus: "warn", wantDetail: "lookups failed"},
		{name: "organization's policy beats a nearer parent's", hostname: "mx.eu.example.com",
			dmarc:      map[string]string{"eu.example.com": "v=DMARC1; p=none", "example.com": strictReject},
			wantStatus: "fail", wantRecord: true, wantDetail: "p=reject"},
		{name: "psd=n cuts the hostname off from its parent", signed: []string{"example.com"},
			dmarc: map[string]string{host: "v=DMARC1; p=reject; psd=n"}, wantStatus: "fail", wantRecord: true},
		{name: "SPF lookup down", down: []string{host},
			dmarc: map[string]string{"example.com": strictReject}, wantStatus: "warn", wantDetail: "lookups failed"},
		{name: "DMARC lookup down does not claim a DKIM pass", signed: []string{"example.com"},
			down: []string{"_dmarc.example.com"}, wantStatus: "warn", wantDetail: "lookups failed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := tt.hostname
			if h == "" {
				h = host
			}
			dns := fakeDNS{txt: map[string][]string{}, host: map[string][]string{h: {"203.0.113.5"}}, mx: tt.mx, down: map[string]bool{}}
			if tt.addrs != nil {
				dns.host[h] = tt.addrs
			}
			if tt.spf != nil {
				dns.txt[h] = tt.spf
			}
			for name, rec := range tt.dmarc {
				dns.txt["_dmarc."+name] = []string{rec}
			}
			for _, name := range tt.down {
				dns.down[name] = true
			}
			var keys []dkimKey
			for _, d := range tt.signed {
				keys = append(keys, dkimKey{domain: d, selector: "s1", public: "QUJD"})
				rec := "v=DKIM1; k=rsa; p=QUJD"
				if tt.stale {
					rec = "v=DKIM1; k=rsa; p=T0xE"
				}
				if !dns.down["s1._domainkey."+d] && d != tt.unpublished {
					dns.txt["s1._domainkey."+d] = []string{rec}
				}
			}
			got := checkSystemMail(context.Background(), dns, h, keys)
			if got.Status != tt.wantStatus {
				t.Fatalf("status = %q (%s), want %q", got.Status, got.Detail, tt.wantStatus)
			}
			if (got.RecordValue != "") != tt.wantRecord {
				t.Errorf("record = %q %q, want one: %v", got.RecordName, got.RecordValue, tt.wantRecord)
			}
			if !strings.Contains(got.Detail, tt.wantDetail) {
				t.Errorf("detail = %q, want it to contain %q", got.Detail, tt.wantDetail)
			}
			if got.From != "noreply@"+h {
				t.Errorf("from = %q", got.From)
			}
		})
	}
}
