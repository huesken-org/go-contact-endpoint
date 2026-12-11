package config

import (
	"cmp"
	"errors"
	"fmt"
	"net/url"
	"os/exec"
	"time"
)

// defaultActionTimeout is used for scripts and webhooks without a configured timeout.
const defaultActionTimeout = 10 * time.Second

// ActionConfig configures what to do with a message: send a mail, run a script or call a webhook.
// It is used for the submissions of an endpoint as well as for spam.
type ActionConfig struct {
	ToEmail   EnvVar `yaml:"to_email"`
	Subject   EnvVar `yaml:"subject"`
	FromEmail EnvVar `yaml:"from_email"`
	// ReplyToField is the form field with the address for the Reply-To header.
	ReplyToField EnvVar `yaml:"reply_to_field"`
	SMTPHost     EnvVar `yaml:"smtp_host"`
	SMTPPort     EnvVar `yaml:"smtp_port"`
	SMTPUser     EnvVar `yaml:"smtp_user"`
	SMTPPassword EnvVar `yaml:"smtp_password"`
	// Script or Webhook is used instead of sending a mail, if set.
	Script  *ScriptConfig  `yaml:"script"`
	Webhook *WebhookConfig `yaml:"webhook"`
}

// ScriptConfig runs a program for every submission, which gets the submission as JSON on stdin.
type ScriptConfig struct {
	// Command is the program and its arguments. It is not interpreted by a shell.
	Command []EnvVar `yaml:"command"`
	Timeout Duration `yaml:"timeout"`
}

// WebhookConfig sends every submission as JSON in a POST request.
type WebhookConfig struct {
	URL     EnvVar            `yaml:"url"`
	Headers map[string]EnvVar `yaml:"headers"`
	Timeout Duration          `yaml:"timeout"`
}

// IsZero reports whether nothing is configured.
func (a *ActionConfig) IsZero() bool {
	return *a == ActionConfig{}
}

// prepare validates the config and sets defaults.
func (a *ActionConfig) prepare() error {
	if a.Script == nil && a.Webhook == nil {
		for _, setting := range []struct {
			name  string
			value EnvVar
		}{
			{"to_email", a.ToEmail},
			{"from_email", a.FromEmail},
			{"smtp_host", a.SMTPHost},
			{"smtp_port", a.SMTPPort},
		} {
			if setting.value == "" {
				return fmt.Errorf("%s is missing (to not send emails, set script or webhook)", setting.name)
			}
		}
		return nil
	}

	if a.Script != nil && a.Webhook != nil {
		return errors.New("script and webhook can not be used together")
	}
	if withoutEmail := (ActionConfig{Script: a.Script, Webhook: a.Webhook}); *a != withoutEmail {
		return errors.New("email settings can not be used together with script or webhook")
	}
	if a.Script != nil {
		if err := a.Script.prepare(); err != nil {
			return fmt.Errorf("script: %w", err)
		}
		return nil
	}
	if err := a.Webhook.prepare(); err != nil {
		return fmt.Errorf("webhook: %w", err)
	}
	return nil
}

// inheritEmail takes all missing email settings from `other`. It does nothing for scripts and webhooks.
func (a *ActionConfig) inheritEmail(other *ActionConfig) {
	if a.Script != nil || a.Webhook != nil {
		return
	}
	a.ToEmail = cmp.Or(a.ToEmail, other.ToEmail)
	a.Subject = cmp.Or(a.Subject, other.Subject)
	a.FromEmail = cmp.Or(a.FromEmail, other.FromEmail)
	a.ReplyToField = cmp.Or(a.ReplyToField, other.ReplyToField)
	// do not send the credentials to a different server
	if a.SMTPHost != "" && a.SMTPHost != other.SMTPHost {
		return
	}
	a.SMTPHost = other.SMTPHost
	a.SMTPPort = cmp.Or(a.SMTPPort, other.SMTPPort)
	a.SMTPUser = cmp.Or(a.SMTPUser, other.SMTPUser)
	a.SMTPPassword = cmp.Or(a.SMTPPassword, other.SMTPPassword)
}

func (s *ScriptConfig) prepare() error {
	if len(s.Command) == 0 {
		return errors.New("command is missing")
	}
	if _, err := exec.LookPath(string(s.Command[0])); err != nil {
		return err
	}
	return prepareTimeout(&s.Timeout)
}

func (w *WebhookConfig) prepare() error {
	if !isHTTPURL(w.URL) {
		// The URL may contain secrets, so it must not be part of the error.
		return errors.New("url must be a valid http or https url")
	}
	return prepareTimeout(&w.Timeout)
}

func prepareTimeout(timeout *Duration) error {
	if *timeout < 0 {
		return errors.New("timeout must be positive")
	}
	if *timeout == 0 {
		*timeout = Duration(defaultActionTimeout)
	}
	return nil
}

func isHTTPURL(s EnvVar) bool {
	u, err := url.Parse(string(s))
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}
