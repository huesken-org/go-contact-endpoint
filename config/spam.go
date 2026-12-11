package config

import (
	"cmp"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
)

// Possible values for SpamReaction.Action.
const (
	// SpamActionDiscard does not process the message.
	SpamActionDiscard = "discard"
	// SpamActionSend processes the message marked as spam, using the ActionConfig
	// of the reaction if set, and the one of the endpoint otherwise.
	SpamActionSend = "send"
)

// SpamConfig configures the spam protection of an endpoint.
// Checks that are not configured are disabled.
//
// To add a check, add its config here and to `checks`, and its implementation to the server package.
type SpamConfig struct {
	// Reaction is used for all checks that do not have their own.
	Reaction   *SpamReaction   `yaml:"reaction"`
	Honeypot   *HoneypotConfig `yaml:"honeypot"`
	Origin     *OriginConfig   `yaml:"origin"`
	Content    *ContentConfig  `yaml:"content"`
	Altcha     *AltchaConfig   `yaml:"altcha"`
	IPLimit    *LimitConfig    `yaml:"ip_limit"`
	Jev        *JevConfig      `yaml:"jev"`
	TotalLimit *LimitConfig    `yaml:"total_limit"`
}

// SpamReaction configures what happens with a submission that is considered spam.
type SpamReaction struct {
	Action EnvVar `yaml:"action"`
	// Redirect is where the sender is redirected to, the success redirect of the endpoint if empty.
	Redirect EnvVar `yaml:"redirect"`
	// ActionConfig is only used by SpamActionSend. Missing email settings are taken from the endpoint.
	ActionConfig `yaml:",inline"`
}

// SpamCheck holds the settings common to all checks, and must be embedded in their configs.
type SpamCheck struct {
	// Reaction to spam found by this check. After loading, it is set for all enabled checks.
	Reaction *SpamReaction `yaml:"reaction"`
}

func (c *SpamCheck) common() *SpamCheck { return c }

// spamCheck is implemented by the configs of all checks.
type spamCheck interface {
	common() *SpamCheck
	// validate checks the settings specific to the check, and sets their defaults.
	validate(corsOrigins []EnvVar) error
}

// HoneypotConfig treats submissions as spam if the (for humans invisible) form field is filled.
type HoneypotConfig struct {
	SpamCheck `yaml:",inline"`
	Field     EnvVar `yaml:"field"`
}

func (c *HoneypotConfig) validate([]EnvVar) error {
	if c.Field == "" {
		return errors.New("field is missing")
	}
	return nil
}

// OriginConfig treats submissions as spam if their Origin header is not in `cors_origins`.
type OriginConfig struct {
	SpamCheck `yaml:",inline"`
	Enabled   Bool `yaml:"enabled"`
}

func (c *OriginConfig) validate(corsOrigins []EnvVar) error {
	// the cors library treats an empty list as "allow all"
	if len(corsOrigins) == 0 {
		return errors.New("cors_origins must be set")
	}
	return nil
}

// ContentConfig treats submissions as spam based on the content of their fields.
type ContentConfig struct {
	SpamCheck `yaml:",inline"`
	// MaxLinks is the number of links allowed in all fields together, nil for no limit.
	MaxLinks *Int `yaml:"max_links"`
	// BlockedWords are words or phrases that must not be in any field, ignoring case and punctuation.
	BlockedWords []EnvVar `yaml:"blocked_words"`
	// RequiredFields are fields that must not be empty.
	RequiredFields []EnvVar `yaml:"required_fields"`
}

func (c *ContentConfig) validate([]EnvVar) error {
	if c.MaxLinks == nil && len(c.BlockedWords) == 0 && len(c.RequiredFields) == 0 {
		return errors.New("at least one of max_links, blocked_words and required_fields must be set")
	}
	if c.MaxLinks != nil && *c.MaxLinks < 0 {
		return errors.New("max_links must not be negative")
	}
	for _, word := range c.BlockedWords {
		if !strings.ContainsFunc(string(word), func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }) {
			return fmt.Errorf("blocked_words: %q contains no letters or digits", word)
		}
	}
	return nil
}

// AltchaConfig treats submissions as spam without a solved ALTCHA challenge (https://altcha.org).
type AltchaConfig struct {
	SpamCheck `yaml:",inline"`
	// Secret signs the challenges.
	Secret EnvVar `yaml:"secret"`
	// Cost is the difficulty of the challenges, as number of PBKDF2 iterations per attempt.
	Cost Int `yaml:"cost"`
	// Expires is how long a challenge can be used.
	Expires Duration `yaml:"expires"`
}

const (
	minAltchaSecretLength = 16
	defaultAltchaCost     = 1000
	defaultAltchaExpires  = 10 * time.Minute
)

func (c *AltchaConfig) validate([]EnvVar) error {
	if len(c.Secret) < minAltchaSecretLength {
		return fmt.Errorf("secret must have at least %d characters", minAltchaSecretLength)
	}
	if c.Cost < 0 || c.Expires < 0 {
		return errors.New("cost and expires must be positive")
	}
	c.Cost = cmp.Or(c.Cost, defaultAltchaCost)
	c.Expires = cmp.Or(c.Expires, Duration(defaultAltchaExpires))
	return nil
}

// JevConfig treats submissions as spam if the AI model Jev (https://typesafe.ai) considers them spam.
//
// This sends the configured fields to an external service.
type JevConfig struct {
	SpamCheck `yaml:",inline"`
	// Fields are the form fields sent to Jev. There is no default, because they may contain personal data.
	Fields []EnvVar `yaml:"fields"`
	APIKey EnvVar   `yaml:"api_key"`
	// Threshold is the spam probability (0 to 1) from which on a submission is spam.
	Threshold Float `yaml:"threshold"`
	// Instructions is the yes/no question asked about the submission, where yes means spam.
	Instructions EnvVar   `yaml:"instructions"`
	Model        EnvVar   `yaml:"model"`
	Timeout      Duration `yaml:"timeout"`
	// URL is the server to use, the one of TypeSafe if empty. The path of the API can be omitted.
	URL EnvVar `yaml:"url"`
}

const (
	defaultJevThreshold    = 0.9
	defaultJevInstructions = "Is this contact form submission spam, for example unsolicited advertising, a scam or phishing?"
	// Not "jev-latest", because a different model may need a different threshold.
	defaultJevModel   = "jev-1.14.0"
	defaultJevTimeout = 5 * time.Second
)

func (c *JevConfig) validate([]EnvVar) error {
	if len(c.Fields) == 0 {
		return errors.New("fields must be set to the form fields that may be sent to Jev")
	}
	if c.URL == "" && c.APIKey == "" {
		return errors.New("api_key is missing")
	}
	if c.URL != "" && !isHTTPURL(c.URL) {
		return errors.New("url must be a valid http or https url")
	}
	c.Threshold = cmp.Or(c.Threshold, defaultJevThreshold)
	if !(c.Threshold > 0 && c.Threshold <= 1) {
		return errors.New("threshold must be between 0 and 1")
	}
	if c.Timeout < 0 {
		return errors.New("timeout must be positive")
	}
	c.Timeout = cmp.Or(c.Timeout, Duration(defaultJevTimeout))
	c.Instructions = cmp.Or(c.Instructions, defaultJevInstructions)
	c.Model = cmp.Or(c.Model, defaultJevModel)
	return nil
}

// LimitConfig treats submissions as spam if there are more than `Max` in the duration `Per`.
type LimitConfig struct {
	SpamCheck `yaml:",inline"`
	Max       Int      `yaml:"max"`
	Per       Duration `yaml:"per"`
}

func (c *LimitConfig) validate([]EnvVar) error {
	if c.Max <= 0 || c.Per <= 0 {
		return errors.New("max and per must be set and positive")
	}
	return nil
}

// checks returns all enabled checks by their name in the config file.
func (s *SpamConfig) checks() map[string]spamCheck {
	checks := map[string]spamCheck{}
	if s.Honeypot != nil {
		checks["honeypot"] = s.Honeypot
	}
	if s.Origin != nil && bool(s.Origin.Enabled) {
		checks["origin"] = s.Origin
	}
	if s.Content != nil {
		checks["content"] = s.Content
	}
	if s.Altcha != nil {
		checks["altcha"] = s.Altcha
	}
	if s.IPLimit != nil {
		checks["ip_limit"] = s.IPLimit
	}
	if s.Jev != nil {
		checks["jev"] = s.Jev
	}
	if s.TotalLimit != nil {
		checks["total_limit"] = s.TotalLimit
	}
	return checks
}

// prepare validates the config and sets the default reaction for all checks without their own.
func (s *SpamConfig) prepare(corsOrigins []EnvVar, endpointAction *ActionConfig) error {
	for name, check := range s.checks() {
		if err := check.validate(corsOrigins); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		common := check.common()
		if common.Reaction == nil {
			common.Reaction = s.Reaction
		}
		if err := common.Reaction.prepare(endpointAction); err != nil {
			return fmt.Errorf("%s: reaction: %w", name, err)
		}
	}
	if s.TotalLimit != nil && s.TotalLimit.Reaction.Action == SpamActionSend {
		return errors.New(`total_limit: action "send" would bypass the limit, set a different reaction for it`)
	}
	return nil
}

// prepare validates the reaction and completes its email settings with the ones of the endpoint.
func (r *SpamReaction) prepare(endpointAction *ActionConfig) error {
	if r == nil {
		return errors.New("missing, set it for the check or for all checks")
	}
	switch r.Action {
	case SpamActionDiscard:
		if !r.ActionConfig.IsZero() {
			return errors.New(`email settings, script and webhook need action "send"`)
		}
		return nil
	case SpamActionSend:
		if r.ActionConfig.IsZero() {
			return nil
		}
		r.ActionConfig.inheritEmail(endpointAction)
		return r.ActionConfig.prepare()
	default:
		return fmt.Errorf("unknown action %q, must be discard or send (both can be combined with redirect)", r.Action)
	}
}
