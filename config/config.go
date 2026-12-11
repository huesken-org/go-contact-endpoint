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
	ToEmail         EnvVar `yaml:"to_email"`
	Subject         EnvVar `yaml:"subject"`
	FromEmail       EnvVar `yaml:"from_email"`
	SMTPHost        EnvVar `yaml:"smtp_host"`
	SMTPPort        EnvVar `yaml:"smtp_port"`
	SMTPUser        EnvVar `yaml:"smtp_user"`
	SMTPPassword    EnvVar `yaml:"smtp_password"`
	SuccessRedirect EnvVar `yaml:"success_redirect"`
	ErrorRedirect   EnvVar `yaml:"error_redirect"`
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

	for i, endpoint := range config.Endpoints {
		if endpoint.Spam == nil {
			continue
		}
		if err := endpoint.Spam.prepare(config.CorsOrigins); err != nil {
			return nil, fmt.Errorf("endpoint %d (host %q, path %q): spam: %w", i+1, endpoint.Host, endpoint.Path, err)
		}
	}

	return &config, nil
}
