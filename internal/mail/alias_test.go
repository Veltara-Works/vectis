package mail

import "testing"

func TestCanonicalSpamListPattern(t *testing.T) {
	cases := []struct {
		scope, pattern, want string
	}{
		// Gmail: dots removed, +tag stripped.
		{"email", "first.last@gmail.com", "firstlast@gmail.com"},
		{"email", "First.Last+News@Gmail.com", "firstlast@gmail.com"},
		{"email", "a.b+c+d@gmail.com", "ab@gmail.com"},
		// googlemail.com becomes gmail.com, even without dots or tags.
		{"email", "someone@googlemail.com", "someone@gmail.com"},
		{"email", "s.o+x@googlemail.com", "so@gmail.com"},
		// Other domains: only the +tag goes; dots stay.
		{"email", "user+news@example.org", "user@example.org"},
		{"email", "first.last@example.org", ""},
		// Already canonical.
		{"email", "firstlast@gmail.com", ""},
		{"email", "plain@example.net", ""},
		// A user starting with "+" is left alone, as rspamd does.
		{"email", "+tag@example.org", ""},
		// Not an address.
		{"email", "no-at-sign", ""},
		{"email", "@example.org", ""},
		{"email", "user@", ""},
		// Domain scope: only googlemail.com changes.
		{"domain", "googlemail.com", "gmail.com"},
		{"domain", "GoogleMail.com", "gmail.com"},
		{"domain", "gmail.com", ""},
		{"domain", "example.org", ""},
		{"other", "user+x@example.org", ""},
	}
	for _, c := range cases {
		if got := CanonicalSpamListPattern(c.scope, c.pattern); got != c.want {
			t.Errorf("CanonicalSpamListPattern(%q, %q) = %q, want %q", c.scope, c.pattern, got, c.want)
		}
	}
}
