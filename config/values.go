package config

import (
	"fmt"
	"net/netip"
	"strconv"
	"time"

	"gopkg.in/yaml.v3"
)

// Int, Float, Bool, Duration and IPRange are typed values that, like EnvVar, support the !env tag.
type (
	Int      int
	Float    float64
	Bool     bool
	Duration time.Duration
	// IPRange is a CIDR range, written as such or as a single IP.
	IPRange struct{ netip.Prefix }
)

func (i *Int) UnmarshalYAML(node *yaml.Node) error {
	return unmarshalParsed(node, func(s string) error {
		v, err := strconv.Atoi(s)
		*i = Int(v)
		return err
	})
}

func (f *Float) UnmarshalYAML(node *yaml.Node) error {
	return unmarshalParsed(node, func(s string) error {
		v, err := strconv.ParseFloat(s, 64)
		*f = Float(v)
		return err
	})
}

func (b *Bool) UnmarshalYAML(node *yaml.Node) error {
	return unmarshalParsed(node, func(s string) error {
		v, err := strconv.ParseBool(s)
		*b = Bool(v)
		return err
	})
}

func (d *Duration) UnmarshalYAML(node *yaml.Node) error {
	return unmarshalParsed(node, func(s string) error {
		v, err := time.ParseDuration(s)
		*d = Duration(v)
		return err
	})
}

func (p *IPRange) UnmarshalYAML(node *yaml.Node) error {
	return unmarshalParsed(node, func(s string) error {
		if addr, err := netip.ParseAddr(s); err == nil {
			p.Prefix = netip.PrefixFrom(addr, addr.BitLen())
			return nil
		}
		v, err := netip.ParsePrefix(s)
		p.Prefix = v
		return err
	})
}

// unmarshalParsed resolves `node` to a string (including !env) and passes it to `parse`.
func unmarshalParsed(node *yaml.Node, parse func(string) error) error {
	var s EnvVar
	if err := s.UnmarshalYAML(node); err != nil {
		return err
	}
	if err := parse(string(s)); err != nil {
		return fmt.Errorf("line %d: %w", node.Line, err)
	}
	return nil
}
