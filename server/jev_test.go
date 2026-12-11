package server

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/RudolfVonKrugstein/go-contact-endpoint/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeJev is a Jev server with a fixed response, which remembers the requests.
type fakeJev struct {
	status   int
	response string
	delay    time.Duration
	requests []string
	auth     string
	path     string
}

func (f *fakeJev) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.requests = append(f.requests, string(body))
	f.path = r.URL.Path
	f.auth = r.Header.Get("Authorization")
	time.Sleep(f.delay)
	w.WriteHeader(f.status)
	_, _ = w.Write([]byte(f.response))
}

func newJevTestHandler(t *testing.T, fake *fakeJev) (http.Handler, *recordingSender) {
	server := httptest.NewServer(fake)
	t.Cleanup(server.Close)
	return newSpamTestHandler(&config.SpamConfig{
		Honeypot: &config.HoneypotConfig{Field: "website", SpamCheck: config.SpamCheck{Reaction: &config.SpamReaction{Action: "send"}}},
		Jev: &config.JevConfig{
			SpamCheck:    config.SpamCheck{Reaction: &config.SpamReaction{Action: "discard", Redirect: "/spam"}},
			Fields:       []config.EnvVar{"message", "topic"},
			APIKey:       "key",
			Threshold:    0.9,
			Instructions: "Spam?",
			Model:        "jev-test",
			Timeout:      config.Duration(300 * time.Millisecond),
			URL:          config.EnvVar(server.URL),
		},
	})
}

func jevAnswer(noul string) string {
	return `{"model": "jev-test", "answers": {"q": {"type": "noul", "noul": ` + noul + `}}}`
}

func TestJevThreshold(t *testing.T) {
	for noul, location := range map[string]string{"0.89": success, "0.9": "/spam", "1": "/spam", "0": success} {
		h, sender := newJevTestHandler(t, &fakeJev{status: 200, response: jevAnswer(noul)})
		assert.Equal(t, location, post(h, "message=hi", goodOrigin, "192.0.2.1:1"), noul)
		assert.Equal(t, location == success, len(sender.mails) == 1, noul)
	}
}

func TestJevOnlyGetsConfiguredFields(t *testing.T) {
	fake := &fakeJev{status: 200, response: jevAnswer("0")}
	h, _ := newJevTestHandler(t, fake)

	post(h, "name=Jane&email=jane@visitor.example&message=hi&topic=a&topic=b", goodOrigin, "192.0.2.1:1")

	require.Len(t, fake.requests, 1)
	assert.JSONEq(t, `{
		"model": "jev-test",
		"state": {"message": "hi", "topic": "a, b"},
		"questions": {"q": {"type": "noul", "instructions": "Spam?"}}
	}`, fake.requests[0])
	assert.Equal(t, "Bearer key", fake.auth)
	assert.Equal(t, "/v1/systemone", fake.path)
}

func TestJevIsNotAskedUnnecessarily(t *testing.T) {
	fake := &fakeJev{status: 200, response: jevAnswer("1")}
	h, sender := newJevTestHandler(t, fake)

	// already known to be spam
	assert.Equal(t, success, post(h, "message=hi&website=x", goodOrigin, "192.0.2.1:1"))
	// nothing to check
	assert.Equal(t, success, post(h, "name=Jane&message=+", goodOrigin, "192.0.2.1:1"))

	assert.Empty(t, fake.requests)
	assert.Len(t, sender.mails, 2)
}

func TestJevLimitsLength(t *testing.T) {
	fake := &fakeJev{status: 200, response: jevAnswer("0")}
	h, _ := newJevTestHandler(t, fake)

	post(h, url.Values{"message": {strings.Repeat("ü", maxJevFieldLength+5)}}.Encode(), goodOrigin, "192.0.2.1:1")

	require.Len(t, fake.requests, 1)
	var request struct{ State map[string]string }
	require.NoError(t, json.Unmarshal([]byte(fake.requests[0]), &request))
	assert.Equal(t, strings.Repeat("ü", maxJevFieldLength), request.State["message"])
}

func TestJevFailureLetsMessageThrough(t *testing.T) {
	var logs bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(previous) })

	tests := []struct {
		name string
		fake fakeJev
		log  string
	}{
		{"error status", fakeJev{status: 422, response: `{"detail": "private message"}`}, "status 422"},
		{"overloaded", fakeJev{status: 529}, "deadline exceeded"},
		{"too slow", fakeJev{status: 200, response: jevAnswer("1"), delay: 600 * time.Millisecond}, "deadline exceeded"},
		{"no json", fakeJev{status: 200, response: "oops"}, "unexpected response"},
		{"no answer", fakeJev{status: 200, response: `{"answers": {}}`}, "no answer"},
		{"no probability", fakeJev{status: 200, response: `{"answers": {"q": {"type": "noul"}}}`}, "no valid probability"},
		{"invalid probability", fakeJev{status: 200, response: jevAnswer("98")}, "no valid probability"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logs.Reset()
			h, sender := newJevTestHandler(t, &tt.fake)
			assert.Equal(t, success, post(h, "message=hi", goodOrigin, "192.0.2.1:1"))
			assert.Len(t, sender.mails, 1)
			assert.Contains(t, logs.String(), "jev check skipped")
			assert.Contains(t, logs.String(), tt.log)
			assert.NotContains(t, logs.String(), "private message")
		})
	}
}
