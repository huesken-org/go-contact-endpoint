package config

import (
	"fmt"
	"os"

	"gopkg.in/yaml.v3"
)

// EnvVar is a custom type to handle !env tags
type EnvVar string

func (e *EnvVar) UnmarshalYAML(value *yaml.Node) error {
	if value.Tag == "!env" {
		val, ok := os.LookupEnv(value.Value)
		if !ok {
			return fmt.Errorf("env var %q not set", value.Value)
		}
		*e = EnvVar(val)
		return nil
	}
	// Fall back to normal string decoding
	var s string
	if err := value.Decode(&s); err != nil {
		return err
	}
	*e = EnvVar(s)
	return nil
}
