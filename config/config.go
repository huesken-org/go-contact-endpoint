/*
Package config is responsible for loading and unmarshaling the config file into the `Config` struct.
*/
package config

import (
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
	SMTPHost        EnvVar `yaml:"smpt_host"`
	SMTPPort        EnvVar `yaml:"smpt_port"`
	SMTPUser        EnvVar `yaml:"smpt_user"`
	SMTPPassword    EnvVar `yaml:"smpt_password"`
	SuccessRedirect EnvVar `yaml:"success_redirect"`
	ErrorRedirect   EnvVar `yaml:"error_redirect"`
}

// Config holds the configuration loaded from file.
type Config struct {
	Bind        EnvVar           `yaml:"bind"`
	CorsOrigins []EnvVar         `yaml:"cors_origins"`
	Endpoints   []EndpointConfig `yaml:"endpoints"`
}

// LoadConfig loads the configuration from `path`.
func LoadConfig(path string) (*Config, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var config Config
	err = yaml.Unmarshal(content, &config)
	if err != nil {
		return nil, err
	}

	return &config, nil
}
