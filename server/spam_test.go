package server

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/RudolfVonKrugstein/go-contact-endpoint/config"
	"github.com/stretchr/testify/assert"
)

type sentMail struct{ to, replyTo, subject, msg string }

// recordingSender remembers all sent mails.
type recordingSender struct{ mails []sentMail }

func (s *recordingSender) SendMail(_, _, _, _, _ string, to string, replyTo string, subject string, msg string) error {
	s.mails = append(s.mails, sentMail{to, replyTo, subject, msg})
	return nil
}

func newSpamTestHandler(spam *config.SpamConfig) (http.Handler, *recordingSender) {
	cfg := createTestConfig()
	cfg.Endpoints[0].Spam = spam
	sender := &recordingSender{}
	return newHandler(cfg, sender), sender
}

// post submits a form and returns the redirect location.
func post(h http.Handler, body string, origin string, remoteAddr string) string {
	req := httptest.NewRequest("POST", "/contact", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	req.RemoteAddr = remoteAddr
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w.Header().Get("Location")
}

const (
	goodOrigin = "http://example.com"
	success    = "http://example.com/success"
)

func TestSpamReactions(t *testing.T) {
	tests := []struct {
		name     string
		reaction config.SpamReaction
		location string
		mailTo   string // empty if no mail should be sent
	}{
		{"discard", config.SpamReaction{Action: "discard"}, success, ""},
		{"discard with redirect", config.SpamReaction{Action: "discard", Redirect: "http://example.com/spam"}, "http://example.com/spam", ""},
		{"send", config.SpamReaction{Action: "send"}, success, "admin@example.com"},
		{"send elsewhere", config.SpamReaction{Action: "send", ActionConfig: config.ActionConfig{ToEmail: "spam@example.com", Subject: "Contact Form"}}, success, "spam@example.com"},
		{"send with redirect", config.SpamReaction{Action: "send", Redirect: "http://example.com/spam"}, "http://example.com/spam", "admin@example.com"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, sender := newSpamTestHandler(&config.SpamConfig{
				Honeypot: &config.HoneypotConfig{Field: "website", SpamCheck: config.SpamCheck{Reaction: &tt.reaction}},
			})

			location := post(h, "name=Bot&website=x", goodOrigin, "192.0.2.1:1")

			assert.Equal(t, tt.location, location)
			if tt.mailTo == "" {
				assert.Empty(t, sender.mails)
			} else if assert.Len(t, sender.mails, 1) {
				assert.Equal(t, tt.mailTo, sender.mails[0].to)
				assert.Equal(t, "[SPAM] Contact Form", sender.mails[0].subject)
			}
		})
	}
}

func TestEmptyHoneypotIsNotSpam(t *testing.T) {
	h, sender := newSpamTestHandler(&config.SpamConfig{
		Honeypot: &config.HoneypotConfig{Field: "website", SpamCheck: config.SpamCheck{Reaction: &config.SpamReaction{Action: "discard"}}},
	})

	post(h, "name=Jane&website=", goodOrigin, "192.0.2.1:1")

	if assert.Len(t, sender.mails, 1) {
		assert.Equal(t, "Contact Form", sender.mails[0].subject)
		assert.Contains(t, sender.mails[0].msg, "Jane")
		assert.NotContains(t, sender.mails[0].msg, "website")
	}
}

func TestOriginCheck(t *testing.T) {
	for origin, allowed := range map[string]bool{goodOrigin: true, "http://evil.example": false, "null": false, "": false} {
		h, sender := newSpamTestHandler(&config.SpamConfig{
			Origin: &config.OriginConfig{Enabled: true, SpamCheck: config.SpamCheck{Reaction: &config.SpamReaction{Action: "discard"}}},
		})
		post(h, "name=Jane", origin, "192.0.2.1:1")
		assert.Equal(t, allowed, len(sender.mails) == 1, "origin %q", origin)
	}
}

func TestIPLimit(t *testing.T) {
	h, sender := newSpamTestHandler(&config.SpamConfig{
		IPLimit: &config.LimitConfig{Max: 2, Per: config.Duration(time.Hour), SpamCheck: config.SpamCheck{Reaction: &config.SpamReaction{Action: "discard", Redirect: "/busy"}}},
	})

	assert.Equal(t, success, post(h, "n=1", goodOrigin, "192.0.2.1:1"))
	assert.Equal(t, success, post(h, "n=2", goodOrigin, "192.0.2.1:2"))
	assert.Equal(t, "/busy", post(h, "n=3", goodOrigin, "192.0.2.1:3"))
	assert.Equal(t, success, post(h, "n=4", goodOrigin, "192.0.2.2:1"))
	assert.Len(t, sender.mails, 3)
}

func TestTotalLimitCountsOnlySentMails(t *testing.T) {
	h, sender := newSpamTestHandler(&config.SpamConfig{
		Honeypot:   &config.HoneypotConfig{Field: "discarded", SpamCheck: config.SpamCheck{Reaction: &config.SpamReaction{Action: "discard"}}},
		Origin:     &config.OriginConfig{Enabled: true, SpamCheck: config.SpamCheck{Reaction: &config.SpamReaction{Action: "send"}}},
		TotalLimit: &config.LimitConfig{Max: 2, Per: config.Duration(time.Hour), SpamCheck: config.SpamCheck{Reaction: &config.SpamReaction{Action: "discard", Redirect: "/busy"}}},
	})

	assert.Equal(t, success, post(h, "discarded=x", goodOrigin, "192.0.2.1:1"))
	assert.Equal(t, success, post(h, "n=sent-as-spam", "http://evil.example", "192.0.2.2:1"))
	assert.Equal(t, success, post(h, "n=ok", goodOrigin, "192.0.2.3:1"))
	assert.Equal(t, "/busy", post(h, "n=ok", goodOrigin, "192.0.2.4:1"))
	assert.Equal(t, "/busy", post(h, "n=spam", "http://evil.example", "192.0.2.5:1"))
	assert.Len(t, sender.mails, 2)
}

func TestBlockingCheckWinsOverSend(t *testing.T) {
	h, sender := newSpamTestHandler(&config.SpamConfig{
		Honeypot: &config.HoneypotConfig{Field: "website", SpamCheck: config.SpamCheck{Reaction: &config.SpamReaction{Action: "send"}}},
		IPLimit:  &config.LimitConfig{Max: 1, Per: config.Duration(time.Hour), SpamCheck: config.SpamCheck{Reaction: &config.SpamReaction{Action: "discard", Redirect: "/busy"}}},
	})

	assert.Equal(t, success, post(h, "website=x", goodOrigin, "192.0.2.1:1"))
	assert.Equal(t, "/busy", post(h, "website=x", goodOrigin, "192.0.2.1:1"))
	assert.Len(t, sender.mails, 1)
}

func TestRateLimiterSlidingWindow(t *testing.T) {
	l := newRateLimiter(2, time.Hour)
	start := time.Now()

	assert.True(t, l.allow("a", start))
	assert.True(t, l.allow("a", start.Add(40*time.Minute)))
	assert.False(t, l.allow("a", start.Add(59*time.Minute)))
	assert.True(t, l.allow("a", start.Add(60*time.Minute)))
	assert.False(t, l.allow("a", start.Add(61*time.Minute)))

	// old keys are forgotten
	assert.True(t, l.allow("b", start.Add(5*time.Hour)))
	assert.Len(t, l.events, 1)
}

func TestClientIP(t *testing.T) {
	trusted := []config.IPRange{{Prefix: netip.MustParsePrefix("10.0.0.0/8")}}
	tests := []struct {
		name, remote string
		forwarded    []string
		want         string
	}{
		{"direct", "192.0.2.1:1", nil, "192.0.2.1"},
		{"header from untrusted client", "192.0.2.1:1", []string{"198.51.100.1"}, "192.0.2.1"},
		{"behind proxy", "10.0.0.1:1", []string{"198.51.100.1"}, "198.51.100.1"},
		{"faked entry is ignored", "10.0.0.1:1", []string{"203.0.113.9, 198.51.100.1"}, "198.51.100.1"},
		{"several proxies and headers", "10.0.0.1:1", []string{"203.0.113.9, 198.51.100.1", "10.0.0.2"}, "198.51.100.1"},
		{"proxy without header", "10.0.0.1:1", nil, "10.0.0.1"},
		{"garbage", "10.0.0.1:1", []string{"garbage"}, "10.0.0.1"},
		{"ipv4 mapped proxy", "[::ffff:10.0.0.1]:1", []string{"2001:db8::1"}, "2001:db8::1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("POST", "/", nil)
			req.RemoteAddr = tt.remote
			req.Header["X-Forwarded-For"] = tt.forwarded
			assert.Equal(t, tt.want, clientIP(req, trusted).String())
		})
	}
}

func TestIPLimitKeyGroupsIPv6(t *testing.T) {
	assert.Equal(t, ipLimitKey(netip.MustParseAddr("2001:db8::1")), ipLimitKey(netip.MustParseAddr("2001:db8::2")))
	assert.NotEqual(t, ipLimitKey(netip.MustParseAddr("192.0.2.1")), ipLimitKey(netip.MustParseAddr("192.0.2.2")))
}
