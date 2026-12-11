package config

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func loadString(t *testing.T, content string) (*Config, error) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return LoadConfig(path)
}

func TestLoadSpamConfig(t *testing.T) {
	t.Setenv("TEST_MAX", "5")
	cfg, err := loadString(t, `
cors_origins: ["https://site.example"]
trusted_proxies: ["127.0.0.1", "10.0.0.0/8"]
endpoints:
  - path: "/contact"
    spam:
      reaction: {action: discard}
      honeypot: {field: website}
      origin:
        enabled: true
        reaction: {action: send, to_email: "spam@site.example"}
      ip_limit: {max: !env TEST_MAX, per: 1h}
      total_limit:
        max: 50
        per: 24h
        reaction: {action: redirect, redirect: "https://site.example/busy"}
`)

	require.NoError(t, err)
	assert.Equal(t, []IPRange{{netip.MustParsePrefix("127.0.0.1/32")}, {netip.MustParsePrefix("10.0.0.0/8")}}, cfg.TrustedProxies)
	discard := &SpamReaction{Action: "discard"}
	assert.Equal(t, &SpamConfig{
		Reaction:   discard,
		Honeypot:   &HoneypotConfig{Field: "website", SpamCheck: SpamCheck{Reaction: discard}},
		Origin:     &OriginConfig{Enabled: true, SpamCheck: SpamCheck{Reaction: &SpamReaction{Action: "send", ToEmail: "spam@site.example"}}},
		IPLimit:    &LimitConfig{Max: 5, Per: Duration(time.Hour), SpamCheck: SpamCheck{Reaction: discard}},
		TotalLimit: &LimitConfig{Max: 50, Per: Duration(24 * time.Hour), SpamCheck: SpamCheck{Reaction: &SpamReaction{Action: "redirect", Redirect: "https://site.example/busy"}}},
	}, cfg.Endpoints[0].Spam)
}

func TestLoadInvalidSpamConfig(t *testing.T) {
	tests := []struct{ name, spam, err string }{
		{"no reaction", `{honeypot: {field: website}}`, "reaction: missing"},
		{"unknown action", `{reaction: {action: explode}, honeypot: {field: website}}`, "unknown action"},
		{"redirect without url", `{reaction: {action: redirect}, honeypot: {field: website}}`, "needs a redirect url"},
		{"honeypot without field", `{reaction: {action: discard}, honeypot: {}}`, "field is missing"},
		{"origin without cors_origins", `{reaction: {action: discard}, origin: {enabled: true}}`, "cors_origins must be set"},
		{"limit without per", `{reaction: {action: discard}, ip_limit: {max: 5}}`, "max and per"},
		{"limit with invalid per", `{reaction: {action: discard}, ip_limit: {max: 5, per: 1day}}`, "unknown unit"},
		{"total limit with send", `{reaction: {action: send}, total_limit: {max: 5, per: 1h}}`, "bypass the limit"},
		{"misspelled check", `{reaction: {action: discard}, honeypott: {field: website}}`, "honeypott not found"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := loadString(t, "endpoints:\n  - path: /contact\n    spam: "+tt.spam+"\n")
			assert.ErrorContains(t, err, tt.err)
		})
	}
}
