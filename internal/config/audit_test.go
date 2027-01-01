package config

import (
	"testing"

	"gopkg.in/yaml.v3"
)

func TestAuditDays(t *testing.T) {
	for in, want := range map[string]int{"{}": 90, "audit: {}": 90, "audit: {retention_days: 0}": 0, "audit: {retention_days: 365}": 365, "audit: {retention_days: -1}": 0} {
		var c struct{ Audit AuditConfig }
		if err := yaml.Unmarshal([]byte(in), &c); err != nil {
			t.Fatal(err)
		}
		if got := c.Audit.Days(); got != want {
			t.Errorf("%s: got %d, want %d", in, got, want)
		}
	}
}
