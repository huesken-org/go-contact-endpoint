package server

import (
	"encoding/base64"
	"encoding/json"
	"math/rand/v2"
	"time"

	"github.com/RudolfVonKrugstein/go-contact-endpoint/config"
	altchalib "github.com/altcha-org/altcha-lib-go/v2"
)

// altchaField is the form field in which the ALTCHA widget submits the solution.
const altchaField = "altcha"

// altcha creates and verifies the ALTCHA challenges of a single endpoint.
type altcha struct {
	secret  string
	cost    int
	expires time.Duration
	// used allows every solution only once. Afterwards its challenge is expired, so it can be forgotten.
	used *rateLimiter
}

// newAltcha creates the challenges for the endpoint with the given host and path.
func newAltcha(cfg *config.AltchaConfig, host string, path string) *altcha {
	expires := time.Duration(cfg.Expires)
	return &altcha{
		// Different for every endpoint, so that a solution can not be used for another one.
		secret:  string(cfg.Secret) + "\n" + host + "\n" + path,
		cost:    int(cfg.Cost),
		expires: expires,
		used:    newRateLimiter(1, expires),
	}
}

// challenge creates a new challenge for the widget.
func (a *altcha) challenge() (altchalib.Challenge, error) {
	// The client has to find this number. Choosing it here makes the effort predictable.
	counter := 5000 + rand.IntN(5000)
	expiresAt := time.Now().Add(a.expires)
	return altchalib.CreateChallenge(altchalib.CreateChallengeOptions{
		Algorithm:           "PBKDF2/SHA-256",
		DeriveKey:           altchalib.DeriveKeyPBKDF2(),
		HMACSignatureSecret: a.secret,
		Cost:                a.cost,
		Counter:             &counter,
		ExpiresAt:           &expiresAt,
	})
}

// check is the spamCheck for submissions without a valid solution.
func (a *altcha) check(s submission) string {
	encoded := s.Form.Get(altchaField)
	if encoded == "" {
		return "altcha solution missing"
	}
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "altcha solution malformed"
	}
	var payload altchalib.Payload
	if err := json.Unmarshal(decoded, &payload); err != nil {
		return "altcha solution malformed"
	}

	result, err := altchalib.VerifySolution(altchalib.VerifySolutionOptions{
		Challenge:           payload.Challenge,
		Solution:            payload.Solution,
		DeriveKey:           altchalib.DeriveKeyPBKDF2(),
		HMACSignatureSecret: a.secret,
	})
	switch {
	case err != nil:
		return "altcha solution malformed"
	case result.Expired:
		return "altcha challenge expired"
	case !result.Verified:
		return "altcha solution wrong"
	case !a.used.allow(payload.Challenge.Signature, time.Now()):
		return "altcha solution already used"
	}
	return ""
}
