package filters

import (
	"errors"
	"fmt"
)

// ErrConflict indicates that the field changed since the caller read it.
var ErrConflict = errors.New("filter field changed")

// ErrInvalid marks a field update that produces an invalid filter config.
var ErrInvalid = errors.New("invalid filter field")

// FieldValues returns a copy of the selected filter field.
func FieldValues(c Config, field string) ([]string, error) {
	var values []string
	switch field {
	case "exclude.tld":
		values = c.Exclude.TLDs
	case "exclude.countries":
		values = c.Exclude.Countries
	case "exclude.domain_suffixes":
		values = c.Exclude.DomainSuffixes
	case "exclude.domains":
		values = c.Exclude.Domains
	case "exclude.cidr":
		values = c.Exclude.CIDRs
	case "include.domains":
		values = c.Include.Domains
	case "include.domain_suffixes":
		values = c.Include.DomainSuffixes
	case "include.cidr":
		values = c.Include.CIDRs
	default:
		return nil, fmt.Errorf("unknown filter field %q", field)
	}
	return append([]string(nil), values...), nil
}

// WithField returns a validated config with only the requested field changed.
func WithField(c Config, field string, values []string) (Config, error) {
	copyValues := append([]string(nil), values...)
	switch field {
	case "exclude.tld":
		c.Exclude.TLDs = copyValues
	case "exclude.countries":
		c.Exclude.Countries = copyValues
	case "exclude.domain_suffixes":
		c.Exclude.DomainSuffixes = copyValues
	case "exclude.domains":
		c.Exclude.Domains = copyValues
	case "exclude.cidr":
		c.Exclude.CIDRs = copyValues
	case "include.domains":
		c.Include.Domains = copyValues
	case "include.domain_suffixes":
		c.Include.DomainSuffixes = copyValues
	case "include.cidr":
		c.Include.CIDRs = copyValues
	default:
		return Config{}, fmt.Errorf("unknown filter field %q", field)
	}
	if _, err := New(c, nil); err != nil {
		return Config{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	return c, nil
}
