package mail

import "strings"

// CanonicalSpamListPattern returns the form in which rspamd will actually see
// a sender that a spam-list pattern names, or "" when the pattern is already
// canonical.
//
// rspamd 4's `aliases` module (on by default) rewrites the envelope and MIME
// From before any Vectis rule runs: dots are removed from a Gmail local part,
// and a "+tag" is stripped from any address (#403). googlemail.com is treated
// as gmail.com by our own rules (rspamd 4.0 rewrote it; 4.3 doesn't). The
// rspamd rules match on both the stored and the canonical key
// (rspamd.local.lua), so an entry still works as typed; this tells the operator
// which address it will really match.
//
// It mirrors canonical_address in rspamd.local.lua. That Lua is the
// authority for matching; this function only drives what the API shows.
//
// scope is "email" (an address) or "domain" (a sender domain).
func CanonicalSpamListPattern(scope, pattern string) string {
	p := strings.ToLower(strings.TrimSpace(pattern))
	switch scope {
	case "domain":
		if p == "googlemail.com" {
			return "gmail.com"
		}
		return ""
	case "email":
		at := strings.LastIndex(p, "@")
		if at <= 0 || at == len(p)-1 {
			return ""
		}
		user, domain := p[:at], p[at+1:]
		switch domain {
		case "gmail.com", "googlemail.com":
			user = strings.ReplaceAll(user, ".", "")
			domain = "gmail.com"
		}
		user = stripPlusTag(user)
		if c := user + "@" + domain; c != p {
			return c
		}
		return ""
	}
	return ""
}

// stripPlusTag drops everything from the first "+" on, as rspamd's
// '^([^%+][^%+]*)(%+.*)$' does: a user that starts with "+" is left alone.
func stripPlusTag(user string) string {
	if user == "" || user[0] == '+' {
		return user
	}
	if i := strings.IndexByte(user, '+'); i > 0 {
		return user[:i]
	}
	return user
}
