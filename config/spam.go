package config

import (
	"errors"
	"fmt"
)

// Possible values for SpamReaction.Action.
const (
	// SpamActionDiscard sends no mail, but pretends success to the sender.
	SpamActionDiscard = "discard"
	// SpamActionRedirect sends no mail and redirects to SpamReaction.Redirect.
	SpamActionRedirect = "redirect"
	// SpamActionSend sends the mail marked as spam, to SpamReaction.ToEmail if set.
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
	IPLimit    *LimitConfig    `yaml:"ip_limit"`
	TotalLimit *LimitConfig    `yaml:"total_limit"`
}

// SpamReaction configures what happens with a submission that is considered spam.
type SpamReaction struct {
	Action   EnvVar `yaml:"action"`
	Redirect EnvVar `yaml:"redirect"`
	ToEmail  EnvVar `yaml:"to_email"`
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
	// validate checks the settings specific to the check.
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
	if s.IPLimit != nil {
		checks["ip_limit"] = s.IPLimit
	}
	if s.TotalLimit != nil {
		checks["total_limit"] = s.TotalLimit
	}
	return checks
}

// prepare validates the config and sets the default reaction for all checks without their own.
func (s *SpamConfig) prepare(corsOrigins []EnvVar) error {
	for name, check := range s.checks() {
		if err := check.validate(corsOrigins); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		common := check.common()
		if common.Reaction == nil {
			common.Reaction = s.Reaction
		}
		if err := common.Reaction.validate(); err != nil {
			return fmt.Errorf("%s: reaction: %w", name, err)
		}
	}
	if s.TotalLimit != nil && s.TotalLimit.Reaction.Action == SpamActionSend {
		return errors.New(`total_limit: action "send" would bypass the limit, set a different reaction for it`)
	}
	return nil
}

func (r *SpamReaction) validate() error {
	if r == nil {
		return errors.New("missing, set it for the check or for all checks")
	}
	switch r.Action {
	case SpamActionDiscard, SpamActionSend:
		return nil
	case SpamActionRedirect:
		if r.Redirect == "" {
			return errors.New(`action "redirect" needs a redirect url`)
		}
		return nil
	default:
		return fmt.Errorf("unknown action %q, must be discard, redirect or send", r.Action)
	}
}
