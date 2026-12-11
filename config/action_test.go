package config

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLoadActions(t *testing.T) {
	t.Setenv("TEST_TOKEN", "secret")
	cfg, err := loadString(t, `
endpoints:
  - script: {command: [sh, -c, "exit 0"], timeout: 3s}
  - webhook:
      url: "https://hook.example/x"
      headers: {Authorization: !env TEST_TOKEN}
`)

	require.NoError(t, err)
	assert.Equal(t, &ScriptConfig{Command: []EnvVar{"sh", "-c", "exit 0"}, Timeout: Duration(3 * time.Second)}, cfg.Endpoints[0].Script)
	assert.Equal(t, &WebhookConfig{
		URL:     "https://hook.example/x",
		Headers: map[string]EnvVar{"Authorization": "secret"},
		Timeout: Duration(defaultActionTimeout),
	}, cfg.Endpoints[1].Webhook)
}

func TestLoadInvalidActions(t *testing.T) {
	tests := []struct{ name, endpoint, err string }{
		{"both", `{script: {command: [sh]}, webhook: {url: "http://a.example"}}`, "can not be used together"},
		{"email and script", `{to_email: a@a.example, script: {command: [sh]}}`, "email settings can not"},
		{"no command", `{script: {}}`, "command is missing"},
		{"unknown command", `{script: {command: [/does/not/exist]}}`, "/does/not/exist"},
		{"negative timeout", `{script: {command: [sh], timeout: -1s}}`, "timeout must be positive"},
		{"invalid url", `{webhook: {url: "hook.example"}}`, "valid http or https url"},
		{"incomplete spam email", `{script: {command: [sh]}, spam: {honeypot: {field: x, reaction: {action: send, to_email: a@a.example}}}}`, "honeypot: reaction: from_email is missing"},
		{"nothing configured", `{path: /contact}`, "to_email is missing"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := loadString(t, "endpoints:\n  - "+tt.endpoint+"\n")
			assert.ErrorContains(t, err, tt.err)
		})
	}
}

func TestInheritEmailKeepsCredentialsOnTheirServer(t *testing.T) {
	endpoint := &ActionConfig{ToEmail: "to", FromEmail: "from", SMTPHost: "a", SMTPPort: "1", SMTPUser: "user", SMTPPassword: "secret"}

	sameServer := &ActionConfig{ToEmail: "spam"}
	sameServer.inheritEmail(endpoint)
	assert.Equal(t, &ActionConfig{ToEmail: "spam", FromEmail: "from", SMTPHost: "a", SMTPPort: "1", SMTPUser: "user", SMTPPassword: "secret"}, sameServer)

	otherServer := &ActionConfig{SMTPHost: "b", SMTPPort: "2"}
	otherServer.inheritEmail(endpoint)
	assert.Equal(t, &ActionConfig{ToEmail: "to", FromEmail: "from", SMTPHost: "b", SMTPPort: "2"}, otherServer)
}
