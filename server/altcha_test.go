package server

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/RudolfVonKrugstein/go-contact-endpoint/config"
	altchalib "github.com/altcha-org/altcha-lib-go/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newFormRequest creates a request with an already parsed form.
func newFormRequest(form url.Values) *http.Request {
	r := httptest.NewRequest("POST", "/contact", nil)
	r.Form = form
	return r
}

func newAltchaTestHandler(expires time.Duration) (http.Handler, *recordingSender) {
	return newSpamTestHandler(&config.SpamConfig{
		Altcha: &config.AltchaConfig{
			Secret:    "0123456789abcdef",
			Cost:      1,
			Expires:   config.Duration(expires),
			SpamCheck: config.SpamCheck{Reaction: &config.SpamReaction{Action: "discard", Redirect: "/spam"}},
		},
	})
}

func getChallenge(t *testing.T, h http.Handler) altchalib.Challenge {
	req := httptest.NewRequest("GET", "/contact", nil)
	req.Header.Set("Origin", goodOrigin)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, goodOrigin, w.Header().Get("Access-Control-Allow-Origin"))
	assert.Equal(t, "no-store", w.Header().Get("Cache-Control"))

	var challenge altchalib.Challenge
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &challenge))
	return challenge
}

func solve(t *testing.T, challenge altchalib.Challenge) altchalib.Payload {
	solution, err := altchalib.SolveChallenge(altchalib.SolveChallengeOptions{Challenge: challenge, DeriveKey: altchalib.DeriveKeyPBKDF2()})
	require.NoError(t, err)
	return altchalib.Payload{Challenge: challenge, Solution: *solution}
}

func altchaForm(t *testing.T, payload altchalib.Payload) string {
	content, err := json.Marshal(payload)
	require.NoError(t, err)
	return url.Values{"name": {"Jane"}, "altcha": {base64.StdEncoding.EncodeToString(content)}}.Encode()
}

func TestAltchaAcceptsSolutionOnce(t *testing.T) {
	h, sender := newAltchaTestHandler(time.Minute)
	form := altchaForm(t, solve(t, getChallenge(t, h)))

	assert.Equal(t, success, post(h, form, goodOrigin, "192.0.2.1:1"))
	assert.Equal(t, "/spam", post(h, form, goodOrigin, "192.0.2.1:1"))
	if assert.Len(t, sender.mails, 1) {
		assert.Contains(t, sender.mails[0].msg, "Jane")
		assert.NotContains(t, sender.mails[0].msg, "altcha")
	}
}

func TestAltchaRejects(t *testing.T) {
	h, sender := newAltchaTestHandler(time.Minute)

	wrong := solve(t, getChallenge(t, h))
	wrong.Solution.DerivedKey = strings.Repeat("0", len(wrong.Solution.DerivedKey))

	easier := getChallenge(t, h)
	easier.Parameters.KeyPrefix = "0"

	expiredHandler, _ := newAltchaTestHandler(-time.Minute)
	expired := solve(t, getChallenge(t, expiredHandler))

	for name, form := range map[string]string{
		"missing":            "name=Jane",
		"not base64":         "altcha=%25",
		"not json":           "altcha=" + base64.URLEncoding.EncodeToString([]byte("nope")),
		"empty object":       "altcha=" + base64.URLEncoding.EncodeToString([]byte("{}")),
		"wrong solution":     altchaForm(t, wrong),
		"modified challenge": altchaForm(t, solve(t, easier)),
		"expired":            altchaForm(t, expired),
	} {
		assert.Equal(t, "/spam", post(h, form, goodOrigin, "192.0.2.1:1"), name)
	}
	assert.Empty(t, sender.mails)
}

func TestAltchaSolutionIsBoundToEndpoint(t *testing.T) {
	cfg := &config.AltchaConfig{Secret: "0123456789abcdef", Cost: 1, Expires: config.Duration(time.Minute)}
	a, b := newAltcha(cfg, "a.example", "/contact"), newAltcha(cfg, "b.example", "/contact")

	challenge, err := a.challenge()
	require.NoError(t, err)
	content, err := json.Marshal(solve(t, challenge))
	require.NoError(t, err)
	s := submission{Request: newFormRequest(url.Values{"altcha": {base64.StdEncoding.EncodeToString(content)}})}

	assert.Equal(t, "altcha solution wrong", b.check(s))
	assert.Empty(t, a.check(s))
}
