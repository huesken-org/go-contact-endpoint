package server

import (
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/RudolfVonKrugstein/go-contact-endpoint/config"
	"github.com/RudolfVonKrugstein/go-contact-endpoint/sendmail"
	"github.com/rs/cors"
)

// submission is what the spam checks get to see. The form of the request is parsed.
type submission struct {
	*http.Request
	ip netip.Addr
}

// spamCheck returns the reason why `s` is considered spam, or an empty string if it is not.
type spamCheck func(s submission) string

// spamVerdict says why a submission is considered spam and what to do about it.
type spamVerdict struct {
	reason string
	configuredReaction
}

// configuredReaction is the reaction of a check.
type configuredReaction struct {
	reaction *config.SpamReaction
	// action to run for the "send" action, nil to use the one of the endpoint.
	action action
}

func newReaction(cfg *config.SpamReaction, mailSender sendmail.MailSender) configuredReaction {
	r := configuredReaction{reaction: cfg}
	if cfg.Action == config.SpamActionSend && !cfg.ActionConfig.IsZero() {
		r.action = newAction(&cfg.ActionConfig, mailSender)
	}
	return r
}

// spamFilter applies the configured spam checks of a single endpoint.
type spamFilter struct {
	checks []configuredCheck
	// totalLimit is not part of `checks`, because it depends on their result.
	totalLimit *configuredCheck
	// altcha is nil if not configured.
	altcha *altcha
}

type configuredCheck struct {
	check spamCheck
	configuredReaction
	// external checks send the message to another service, so they only get what is not already known to be spam.
	external bool
}

// newSpamFilter sets up all spam checks enabled for the endpoint.
func newSpamFilter(endpoint *config.EndpointConfig, c *cors.Cors, mailSender sendmail.MailSender) *spamFilter {
	f := &spamFilter{}
	cfg := endpoint.Spam
	if cfg == nil {
		return f
	}
	if h := cfg.Honeypot; h != nil {
		f.checks = append(f.checks, configuredCheck{check: honeypotCheck(string(h.Field)), configuredReaction: newReaction(h.Reaction, mailSender)})
	}
	if o := cfg.Origin; o != nil && bool(o.Enabled) {
		f.checks = append(f.checks, configuredCheck{check: originCheck(c), configuredReaction: newReaction(o.Reaction, mailSender)})
	}
	if cfg.Content != nil {
		f.checks = append(f.checks, configuredCheck{check: contentCheck(cfg), configuredReaction: newReaction(cfg.Content.Reaction, mailSender)})
	}
	if a := cfg.Altcha; a != nil {
		f.altcha = newAltcha(a, string(endpoint.Host), string(endpoint.Path))
		f.checks = append(f.checks, configuredCheck{check: f.altcha.check, configuredReaction: newReaction(a.Reaction, mailSender)})
	}
	if l := cfg.IPLimit; l != nil {
		f.checks = append(f.checks, configuredCheck{check: ipLimitCheck(l), configuredReaction: newReaction(l.Reaction, mailSender)})
	}
	if cfg.Jev != nil {
		f.checks = append(f.checks, configuredCheck{check: jevCheck(endpoint), configuredReaction: newReaction(cfg.Jev.Reaction, mailSender), external: true})
	}
	if l := cfg.TotalLimit; l != nil {
		f.totalLimit = &configuredCheck{check: totalLimitCheck(l), configuredReaction: newReaction(l.Reaction, mailSender)}
	}
	return f
}

// check returns nil if the submission is not spam.
//
// The first check that blocks the message decides. The "send" action does not block it,
// so it only applies if none of the other checks does.
func (f *spamFilter) check(s submission) *spamVerdict {
	var verdict *spamVerdict
	for _, c := range f.checks {
		if c.external && verdict != nil {
			continue
		}
		reason := c.check(s)
		if reason == "" {
			continue
		}
		if c.reaction.Action != config.SpamActionSend {
			return &spamVerdict{reason, c.configuredReaction}
		}
		if verdict == nil {
			verdict = &spamVerdict{reason, c.configuredReaction}
		}
	}

	// Only reached if the message is not blocked, so the limit counts exactly those (including ones marked as spam).
	if f.totalLimit != nil {
		if reason := f.totalLimit.check(s); reason != "" {
			return &spamVerdict{reason, f.totalLimit.configuredReaction}
		}
	}
	return verdict
}

func honeypotCheck(field string) spamCheck {
	return func(s submission) string {
		if strings.Join(s.Form[field], "") != "" {
			return "honeypot field filled"
		}
		return ""
	}
}

func originCheck(c *cors.Cors) spamCheck {
	return func(s submission) string {
		if !c.OriginAllowed(s.Request) {
			return "origin not allowed"
		}
		return ""
	}
}

func ipLimitCheck(l *config.LimitConfig) spamCheck {
	limiter := newRateLimiter(int(l.Max), time.Duration(l.Per))
	return func(s submission) string {
		if !limiter.allow(ipLimitKey(s.ip), time.Now()) {
			return "ip limit exceeded"
		}
		return ""
	}
}

func totalLimitCheck(l *config.LimitConfig) spamCheck {
	limiter := newRateLimiter(int(l.Max), time.Duration(l.Per))
	return func(submission) string {
		if !limiter.allow("", time.Now()) {
			return "total limit exceeded"
		}
		return ""
	}
}

// ipLimitKey groups IPv6 addresses by their /64 network, as a single client usually owns all of it.
func ipLimitKey(ip netip.Addr) string {
	if ip.Is6() {
		if prefix, err := ip.Prefix(64); err == nil {
			return prefix.String()
		}
	}
	return ip.String()
}

// clientIP returns the IP of the client that sent the request.
//
// X-Forwarded-For can be set to anything by the client, so it is only followed
// as far as the entries have been added by one of the `trusted` proxies.
func clientIP(r *http.Request, trusted []config.IPRange) netip.Addr {
	ip, ok := parseIP(r.RemoteAddr)
	if !ok {
		return ip
	}
	forwarded := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(forwarded) - 1; i >= 0 && isTrusted(ip, trusted); i-- {
		next, ok := parseIP(strings.TrimSpace(forwarded[i]))
		if !ok {
			break
		}
		ip = next
	}
	return ip
}

func isTrusted(ip netip.Addr, trusted []config.IPRange) bool {
	for _, t := range trusted {
		if t.Contains(ip) {
			return true
		}
	}
	return false
}

// parseIP parses an IP with or without port.
func parseIP(s string) (netip.Addr, bool) {
	if addrPort, err := netip.ParseAddrPort(s); err == nil {
		return addrPort.Addr().Unmap().WithZone(""), true
	}
	addr, err := netip.ParseAddr(s)
	return addr.Unmap().WithZone(""), err == nil
}

// rateLimiter allows `max` events per key in any time span of length `per`.
type rateLimiter struct {
	max int
	per time.Duration

	mu        sync.Mutex
	events    map[string][]time.Time // allowed events, oldest first
	lastSweep time.Time
}

func newRateLimiter(max int, per time.Duration) *rateLimiter {
	return &rateLimiter{max: max, per: per, events: map[string][]time.Time{}}
}

// allow reports whether another event is allowed, and counts it if so.
func (l *rateLimiter) allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	// forget keys that have not been seen for a while
	if now.Sub(l.lastSweep) >= l.per {
		for k, events := range l.events {
			if now.Sub(events[len(events)-1]) >= l.per {
				delete(l.events, k)
			}
		}
		l.lastSweep = now
	}

	events := l.events[key]
	for len(events) > 0 && now.Sub(events[0]) >= l.per {
		events = events[1:]
	}
	if len(events) >= l.max {
		return false
	}
	l.events[key] = append(events, now)
	return true
}
