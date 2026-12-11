package config

import (
	"errors"
	"fmt"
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
	IPLimit    *LimitConfig    `yaml:"ip_limit"`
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
