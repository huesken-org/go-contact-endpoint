/*
Package config is responsible for loading and unmarshaling the config file into the `Config` struct.
*/
package config

import (
	"bytes"
	"fmt"
	"os"

	"gopkg.in/yaml.v3"
)

// EndpointConfig is the configuration of a single endpoint,
// of which there may be multiple.
type EndpointConfig struct {
	Host            EnvVar `yaml:"host"`
	Path            EnvVar `yaml:"path"`
	SuccessRedirect EnvVar `yaml:"success_redirect"`
	ErrorRedirect   EnvVar `yaml:"error_redirect"`
	// ActionConfig is what to do with a submission.
	ActionConfig `yaml:",inline"`
	// Spam is the spam protection, nil if disabled.
	Spam *SpamConfig `yaml:"spam"`
}

// Config holds the configuration loaded from file.
type Config struct {
	Bind        EnvVar   `yaml:"bind"`
	CorsOrigins []EnvVar `yaml:"cors_origins"`
	// TrustedProxies are the proxies whose X-Forwarded-For header is used to find the IP of the client.
	TrustedProxies []IPRange        `yaml:"trusted_proxies"`
	Endpoints      []EndpointConfig `yaml:"endpoints"`
}

// LoadConfig loads the configuration from `path`.
func LoadConfig(path string) (*Config, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var config Config
	decoder := yaml.NewDecoder(bytes.NewReader(content))
	// A misspelled key must not silently disable the spam protection.
	decoder.KnownFields(true)
	err = decoder.Decode(&config)
	if err != nil {
		return nil, err
	}

	for i := range config.Endpoints {
		endpoint := &config.Endpoints[i]
		if err := endpoint.prepare(config.CorsOrigins); err != nil {
			return nil, fmt.Errorf("endpoint %d (host %q, path %q): %w", i+1, endpoint.Host, endpoint.Path, err)
		}
	}

	return &config, nil
}

// prepare validates the config and sets defaults.
func (e *EndpointConfig) prepare(corsOrigins []EnvVar) error {
	if err := e.ActionConfig.prepare(); err != nil {
		return err
	}
	if e.Spam != nil {
		if err := e.Spam.prepare(corsOrigins, &e.ActionConfig); err != nil {
			return fmt.Errorf("spam: %w", err)
		}
	}
	return nil
}
