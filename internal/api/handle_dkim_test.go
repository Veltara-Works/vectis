package api

import (
	"context"
	"net"
	"strings"
	"testing"

	"github.com/Veltara-Works/vectis/internal/dkim"
	"github.com/Veltara-Works/vectis/internal/repository"
)

type fakeTXT map[string]string

func (f fakeTXT) LookupTXT(_ context.Context, name string) ([]string, error) {
	switch v := f[strings.TrimSuffix(name, ".")]; v {
	case "":
		return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
	case "broken":
		return nil, &net.DNSError{Err: "server misbehaving"}
	default:
		return []string{v}, nil
	}
}

// Another selector signs at once, so a record that works isn't swapped for one that doesn't.
func TestDKIMSelectorProblem(t *testing.T) {
	s := &Server{dkimBasePath: t.TempDir()}
	kp, err := dkim.GenerateKey(s.dkimBasePath, "example.com", "one")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dkim.GenerateKey(s.dkimBasePath, "example.com", "other"); err != nil {
		t.Fatal(err)
	}
	const one, two = "one._domainkey.example.com", "two._domainkey.example.com"
	waiting, value := "one-r", kp.DNSRecord()
	for _, tc := range []struct {
		name, selector string
		next           *string
		dns            fakeTXT
		want           string
	}{
		{"unchanged", "one", nil, fakeTXT{one: value}, ""},
		{"both published", "two", nil, fakeTXT{one: value, two: value}, ""},
		{"only the old one published", "two", nil, fakeTXT{one: value}, "DKIM_RECORD_NOT_FOUND"},
		{"the new one has another key", "two", nil, fakeTXT{one: value, two: "v=DKIM1; p=abc"}, "DKIM_RECORD_NOT_FOUND"},
		{"the new one can't be looked up", "two", nil, fakeTXT{one: value, two: "broken"}, "DKIM_RECORD_NOT_FOUND"},
		{"the old one can't be looked up", "two", nil, fakeTXT{one: "broken"}, "DKIM_RECORD_NOT_FOUND"},
		{"nothing published yet", "two", nil, fakeTXT{}, ""},
		{"another key's selector", "other", nil, fakeTXT{}, "DKIM_SELECTOR_IN_USE"},
		{"a key is waiting", "two", &waiting, fakeTXT{one: value, two: value}, "DKIM_KEY_WAITING"},
	} {
		domain := &repository.Domain{Name: "example.com", DKIMSelector: "one", DKIMKeyPath: &kp.KeyPath, DKIMNextSelector: tc.next}
		if code, problem := s.dkimSelectorProblem(context.Background(), tc.dns, domain, tc.selector); code != tc.want || (code == "") != (problem == "") {
			t.Errorf("%s: got %q (%s), want %q", tc.name, code, problem, tc.want)
		}
	}
}

func TestPublishesDKIMKey(t *testing.T) {
	const want = "v=DKIM1; k=rsa; p=AbC+/123=="
	for _, tc := range []struct {
		name  string
		found []string
		ok    bool
	}{
		{"the same", []string{want}, true},
		{"other records too", []string{"something", want}, true},
		{"written differently", []string{"k=rsa;p=AbC+ /123== ; t=s;"}, true},
		{"another key", []string{"v=DKIM1; k=rsa; p=abc+/123=="}, false},
		{"revoked", []string{"v=DKIM1; p="}, false},
		{"cut off", []string{"v=DKIM1; k=rsa; p=AbC+"}, false},
		{"none", nil, false},
	} {
		if got := publishesDKIMKey(tc.found, want); got != tc.ok {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.ok)
		}
	}
	if publishesDKIMKey([]string{"v=DKIM1; p="}, "v=DKIM1; p=") {
		t.Error("an empty key matched")
	}
}
