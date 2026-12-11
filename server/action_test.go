package server

import (
	"bytes"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/RudolfVonKrugstein/go-contact-endpoint/config"
	"github.com/stretchr/testify/assert"
)

const (
	failure      = "http://example.com/error"
	expectedJSON = `{
		"host": "example.com", "path": "/contact",
		"fields": {"name": ["$(touch pwned)"], "topic": ["a", "b"]}, "files": {},
		"spam": false, "spam_reason": ""
	}`
	actionForm = "name=$(touch+pwned)&topic=a&topic=b&website="
)

// newActionTestHandler creates a handler for an endpoint which marks messages with a filled "website" as spam.
func newActionTestHandler(script *config.ScriptConfig, webhook *config.WebhookConfig) (http.Handler, *recordingSender) {
	cfg := createTestConfig()
	cfg.Endpoints[0].Script = script
	cfg.Endpoints[0].Webhook = webhook
	cfg.Endpoints[0].Spam = &config.SpamConfig{
		Honeypot: &config.HoneypotConfig{Field: "website", SpamCheck: config.SpamCheck{Reaction: &config.SpamReaction{Action: "send"}}},
	}
	sender := &recordingSender{}
	return newHandler(cfg, sender), sender
}

func script(timeout time.Duration, args ...config.EnvVar) *config.ScriptConfig {
	return &config.ScriptConfig{Command: append([]config.EnvVar{"sh", "-c"}, args...), Timeout: config.Duration(timeout)}
}

func TestScriptGetsMessage(t *testing.T) {
	out := filepath.Join(t.TempDir(), "out.json")
	h, sender := newActionTestHandler(script(10*time.Second, `cat > "$0"`, config.EnvVar(out)), nil)

	assert.Equal(t, success, post(h, actionForm, "", "192.0.2.1:1"))

	content, err := os.ReadFile(out)
	assert.NoError(t, err)
	assert.JSONEq(t, expectedJSON, string(content))
	assert.Empty(t, sender.mails)
}

func TestScriptFailures(t *testing.T) {
	h, _ := newActionTestHandler(script(10*time.Second, "exit 3"), nil)
	assert.Equal(t, failure, post(h, "name=Jane", "", "192.0.2.1:1"))

	// the sleep is a child of the shell and survives its kill
	h, _ = newActionTestHandler(script(100*time.Millisecond, "sleep 5; true"), nil)
	start := time.Now()
	assert.Equal(t, failure, post(h, "name=Jane", "", "192.0.2.1:1"))
	assert.Less(t, time.Since(start), 3*time.Second)
}

func TestWebhookGetsMessage(t *testing.T) {
	var body, auth, contentType string
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		body, auth, contentType = string(b), r.Header.Get("Authorization"), r.Header.Get("Content-Type")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer hook.Close()
	h, sender := newActionTestHandler(nil, &config.WebhookConfig{
		URL:     config.EnvVar(hook.URL),
		Headers: map[string]config.EnvVar{"Authorization": "Bearer x"},
		Timeout: config.Duration(10 * time.Second),
	})

	assert.Equal(t, success, post(h, actionForm, "", "192.0.2.1:1"))
	assert.JSONEq(t, expectedJSON, body)
	assert.Equal(t, "Bearer x", auth)
	assert.Equal(t, "application/json", contentType)
	assert.Empty(t, sender.mails)

	assert.Equal(t, success, post(h, "website=x", "", "192.0.2.1:1"))
	assert.Contains(t, body, `"spam":true,"spam_reason":"honeypot field filled"`)
}

func TestWebhookFailures(t *testing.T) {
	var logs bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(previous) })

	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "/ok", http.StatusFound)
		case "/error":
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	for _, path := range []string{"/redirect", "/error", "/secret-token"} {
		if path == "/secret-token" {
			hook.Close() // connection refused
		}
		h, _ := newActionTestHandler(nil, &config.WebhookConfig{URL: config.EnvVar(hook.URL + path), Timeout: config.Duration(10 * time.Second)})
		assert.Equal(t, failure, post(h, "name=Jane", "", "192.0.2.1:1"), path)
	}
	assert.Contains(t, logs.String(), "connection refused")
	assert.NotContains(t, logs.String(), "secret-token")
}

func TestSpamHasItsOwnAction(t *testing.T) {
	out := filepath.Join(t.TempDir(), "out.json")
	cfg := createTestConfig()
	cfg.Endpoints[0].Spam = &config.SpamConfig{
		Honeypot: &config.HoneypotConfig{Field: "website", SpamCheck: config.SpamCheck{Reaction: &config.SpamReaction{
			Action:       "send",
			ActionConfig: config.ActionConfig{Script: script(10*time.Second, `cat > "$0"`, config.EnvVar(out))},
		}}},
	}
	sender := &recordingSender{}
	h := newHandler(cfg, sender)

	// spam runs the script, and nothing else
	assert.Equal(t, success, post(h, "website=x", "", "192.0.2.1:1"))
	content, err := os.ReadFile(out)
	assert.NoError(t, err)
	assert.Contains(t, string(content), `"spam":true`)
	assert.Empty(t, sender.mails)

	// everything else is still sent as mail
	assert.NoError(t, os.Remove(out))
	assert.Equal(t, success, post(h, "name=Jane", "", "192.0.2.1:1"))
	assert.Len(t, sender.mails, 1)
	assert.NoFileExists(t, out)
}
