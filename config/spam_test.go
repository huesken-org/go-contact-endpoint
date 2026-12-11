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

// emailYAML are the required email settings of an endpoint.
const emailYAML = `to_email: to@a.example, from_email: from@a.example, smtp_host: smtp.example, smtp_port: 25`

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
    to_email: "to@site.example"
    from_email: "from@site.example"
    smtp_host: "smtp.example"
    smtp_port: 587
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
        reaction: {action: discard, redirect: "https://site.example/busy"}
`)

	require.NoError(t, err)
	assert.Equal(t, []IPRange{{netip.MustParsePrefix("127.0.0.1/32")}, {netip.MustParsePrefix("10.0.0.0/8")}}, cfg.TrustedProxies)
	discard := &SpamReaction{Action: "discard"}
	assert.Equal(t, &SpamConfig{
		Reaction: discard,
		Honeypot: &HoneypotConfig{Field: "website", SpamCheck: SpamCheck{Reaction: discard}},
		Origin: &OriginConfig{Enabled: true, SpamCheck: SpamCheck{Reaction: &SpamReaction{Action: "send", ActionConfig: ActionConfig{
			ToEmail: "spam@site.example", FromEmail: "from@site.example", SMTPHost: "smtp.example", SMTPPort: "587",
		}}}},
		IPLimit:    &LimitConfig{Max: 5, Per: Duration(time.Hour), SpamCheck: SpamCheck{Reaction: discard}},
		TotalLimit: &LimitConfig{Max: 50, Per: Duration(24 * time.Hour), SpamCheck: SpamCheck{Reaction: &SpamReaction{Action: "discard", Redirect: "https://site.example/busy"}}},
	}, cfg.Endpoints[0].Spam)
}

func TestLoadInvalidSpamConfig(t *testing.T) {
	tests := []struct{ name, spam, err string }{
		{"no reaction", `{honeypot: {field: website}}`, "reaction: missing"},
		{"unknown action", `{reaction: {action: explode}, honeypot: {field: website}}`, "unknown action"},
		{"redirect is not an action", `{reaction: {action: redirect}, honeypot: {field: website}}`, "must be discard or send"},
		{"honeypot without field", `{reaction: {action: discard}, honeypot: {}}`, "field is missing"},
		{"origin without cors_origins", `{reaction: {action: discard}, origin: {enabled: true}}`, "cors_origins must be set"},
		{"limit without per", `{reaction: {action: discard}, ip_limit: {max: 5}}`, "max and per"},
		{"limit with invalid per", `{reaction: {action: discard}, ip_limit: {max: 5, per: 1day}}`, "unknown unit"},
		{"total limit with send", `{reaction: {action: send}, total_limit: {max: 5, per: 1h}}`, "bypass the limit"},
		{"discard with script", `{reaction: {action: discard, script: {command: [sh]}}, honeypot: {field: website}}`, `need action "send"`},
		{"invalid script", `{reaction: {action: send, script: {}}, honeypot: {field: website}}`, "honeypot: reaction: script: command is missing"},
		{"script and email", `{reaction: {action: send, to_email: a@a.example, script: {command: [sh]}}, honeypot: {field: website}}`, "email settings can not"},
		{"content without rules", `{reaction: {action: discard}, content: {}}`, "at least one of"},
		{"negative max_links", `{reaction: {action: discard}, content: {max_links: -1}}`, "must not be negative"},
		{"blocked word without letters", `{reaction: {action: discard}, content: {blocked_words: ["$$$"]}}`, "no letters or digits"},
		{"altcha without secret", `{reaction: {action: discard}, altcha: {}}`, "secret must have"},
		{"altcha with negative cost", `{reaction: {action: discard}, altcha: {secret: 0123456789abcdef, cost: -1}}`, "must be positive"},
		{"jev without fields", `{reaction: {action: discard}, jev: {api_key: x}}`, "fields must be set"},
		{"jev without key", `{reaction: {action: discard}, jev: {fields: [message]}}`, "api_key is missing"},
		{"jev with invalid url", `{reaction: {action: discard}, jev: {fields: [message], url: "localhost:1"}}`, "valid http or https url"},
		{"jev with threshold in percent", `{reaction: {action: discard}, jev: {api_key: x, fields: [message], threshold: 90}}`, "between 0 and 1"},
		{"jev with NaN threshold", `{reaction: {action: discard}, jev: {api_key: x, fields: [message], threshold: NaN}}`, "between 0 and 1"},
		{"misspelled check", `{reaction: {action: discard}, honeypott: {field: website}}`, "honeypott not found"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := loadString(t, "endpoints:\n  - {"+emailYAML+", spam: "+tt.spam+"}\n")
			assert.ErrorContains(t, err, tt.err)
		})
	}
}

func TestLoadContentAndAltcha(t *testing.T) {
	t.Setenv("TEST_SECRET", "0123456789abcdef")
	cfg, err := loadString(t, `
endpoints:
  - {`+emailYAML+`, spam: {
      reaction: {action: discard},
      content: {max_links: 0, blocked_words: [casino], required_fields: [name]},
      altcha: {secret: !env TEST_SECRET}}}
`)

	require.NoError(t, err)
	common := SpamCheck{Reaction: &SpamReaction{Action: "discard"}}
	noLinks := Int(0)
	assert.Equal(t, &ContentConfig{SpamCheck: common, MaxLinks: &noLinks, BlockedWords: []EnvVar{"casino"}, RequiredFields: []EnvVar{"name"}}, cfg.Endpoints[0].Spam.Content)
	assert.Equal(t, &AltchaConfig{SpamCheck: common, Secret: "0123456789abcdef", Cost: 1000, Expires: Duration(10 * time.Minute)}, cfg.Endpoints[0].Spam.Altcha)
}

func TestLoadJev(t *testing.T) {
	t.Setenv("TEST_KEY", "secret")
	cfg, err := loadString(t, `
endpoints:
  - {`+emailYAML+`, spam: {reaction: {action: discard}, jev: {api_key: !env TEST_KEY, fields: [message], threshold: 0.8}}}
`)

	require.NoError(t, err)
	assert.Equal(t, &JevConfig{
		SpamCheck:    SpamCheck{Reaction: &SpamReaction{Action: "discard"}},
		Fields:       []EnvVar{"message"},
		APIKey:       "secret",
		Threshold:    0.8,
		Instructions: defaultJevInstructions,
		Model:        "jev-1.14.0",
		Timeout:      Duration(5 * time.Second),
	}, cfg.Endpoints[0].Spam.Jev)
}
