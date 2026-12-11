package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLoadConfigReadsAllFields(t *testing.T) {
	// setup
	t.Setenv("TEST_SMTP_PASSWORD", "secret")
	path := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(path, []byte(`
bind: ":9090"
cors_origins:
  - "https://site.example"
endpoints:
  - host: "contact.example"
    path: "/contact"
    to_email: "to@site.example"
    subject: "Hello"
    from_email: "from@site.example"
    reply_to_field: "email"
    smtp_host: "smtp.example"
    smtp_port: 587
    smtp_user: "user"
    smtp_password: !env TEST_SMTP_PASSWORD
    success_redirect: "https://site.example/thank-you"
    error_redirect: "https://site.example/error"
`), 0o600))

	// act
	cfg, err := LoadConfig(path)

	// test
	require.NoError(t, err)
	assert.Equal(t, &Config{
		Bind:        ":9090",
		CorsOrigins: []EnvVar{"https://site.example"},
		Endpoints: []EndpointConfig{{
			Host: "contact.example",
			Path: "/contact",
			ActionConfig: ActionConfig{
				ToEmail:      "to@site.example",
				Subject:      "Hello",
				FromEmail:    "from@site.example",
				ReplyToField: "email",
				SMTPHost:     "smtp.example",
				SMTPPort:     "587",
				SMTPUser:     "user",
				SMTPPassword: "secret",
			},
			SuccessRedirect: "https://site.example/thank-you",
			ErrorRedirect:   "https://site.example/error",
		}},
	}, cfg)
}
