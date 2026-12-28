package repository

import (
	"strings"
	"testing"
)

func TestValidDomainName(t *testing.T) {
	for _, name := range []string{
		"example.com", "Example.COM", "news.example.com.au", "a.io", "x--y.example.org", "123.example",
		"xn--bcher-kva.example", "xn--e1afmkfd.xn--p1ai",
	} {
		if !ValidDomainName(name) {
			t.Errorf("%q should be valid", name)
		}
	}
	for _, name := range []string{
		"", "localhost", ".com", "example.com.", "-a.com", "a-.com", "a..com", "a_b.com", "example.c", "example.123",
		"example.xn--", "example.xn--a-", "exa mple.com", "example.com\n", "\nexample.com", `a".com`, "a}.com", "bücher.example",
	} {
		if ValidDomainName(name) {
			t.Errorf("%q should not be valid", name)
		}
	}
	if long := strings.Repeat("a.", 5000) + "com"; !ValidDomainName(long) {
		t.Error("a long name should still be checked in one go")
	}
}
