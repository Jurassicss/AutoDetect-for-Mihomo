package filters

import (
	"net"
	"strings"

	"golang.org/x/net/idna"
)

// Config describes automatic-classification filters. Include rules take
// precedence over exclude rules. Empty TLD lists receive the safe RU defaults.
type Config struct {
	Exclude ExcludeConfig `yaml:"exclude" json:"exclude"`
	Include IncludeConfig `yaml:"include" json:"include"`
}
type ExcludeConfig struct {
	TLDs           []string `yaml:"tld" json:"tld"`
	Countries      []string `yaml:"countries" json:"countries"`
	DomainSuffixes []string `yaml:"domain_suffixes" json:"domain_suffixes"`
	Domains        []string `yaml:"domains" json:"domains"`
	CIDRs          []string `yaml:"cidr" json:"cidr"`
}
type IncludeConfig struct {
	Domains        []string `yaml:"domains" json:"domains"`
	DomainSuffixes []string `yaml:"domain_suffixes" json:"domain_suffixes"`
	CIDRs          []string `yaml:"cidr" json:"cidr"`
}

// CountryLookup may be implemented by a local GeoIP database.
type CountryLookup interface{ Country(net.IP) (string, bool) }

type Matcher struct {
	cfg                                      Config
	excludeTLD, excludeSuffix, excludeDomain map[string]struct{}
	includeSuffix, includeDomain             map[string]struct{}
	excludeCIDR, includeCIDR                 []*net.IPNet
	countries                                map[string]struct{}
	geo                                      CountryLookup
}

func New(cfg Config, geo CountryLookup) (*Matcher, error) {
	if len(cfg.Exclude.TLDs) == 0 {
		cfg.Exclude.TLDs = []string{"ru", "рф", "su"}
	}
	m := &Matcher{cfg: cfg, geo: geo, excludeTLD: map[string]struct{}{}, excludeSuffix: map[string]struct{}{}, excludeDomain: map[string]struct{}{}, includeSuffix: map[string]struct{}{}, includeDomain: map[string]struct{}{}, countries: map[string]struct{}{}}
	for _, v := range cfg.Exclude.TLDs {
		m.excludeTLD[strings.TrimPrefix(normalize(v), ".")] = struct{}{}
	}
	for _, v := range cfg.Exclude.DomainSuffixes {
		m.excludeSuffix[normalize(v)] = struct{}{}
	}
	for _, v := range cfg.Exclude.Domains {
		m.excludeDomain[normalize(v)] = struct{}{}
	}
	for _, v := range cfg.Include.DomainSuffixes {
		m.includeSuffix[normalize(v)] = struct{}{}
	}
	for _, v := range cfg.Include.Domains {
		m.includeDomain[normalize(v)] = struct{}{}
	}
	for _, v := range cfg.Exclude.Countries {
		m.countries[strings.ToUpper(strings.TrimSpace(v))] = struct{}{}
	}
	var err error
	if m.excludeCIDR, err = parseCIDRs(cfg.Exclude.CIDRs); err != nil {
		return nil, err
	}
	if m.includeCIDR, err = parseCIDRs(cfg.Include.CIDRs); err != nil {
		return nil, err
	}
	return m, nil
}

func normalize(s string) string {
	s = strings.TrimSpace(strings.TrimSuffix(strings.ToLower(s), "."))
	s = strings.TrimPrefix(s, "+.")
	if s == "" {
		return ""
	}
	ascii, err := idna.Lookup.ToASCII(s)
	if err == nil {
		return strings.ToLower(ascii)
	}
	return s
}
func parseCIDRs(values []string) ([]*net.IPNet, error) {
	out := make([]*net.IPNet, 0, len(values))
	for _, v := range values {
		_, n, e := net.ParseCIDR(strings.TrimSpace(v))
		if e != nil {
			return nil, e
		}
		out = append(out, n)
	}
	return out, nil
}
func matches(name, rule string) bool { return name == rule || strings.HasSuffix(name, "."+rule) }
func anyMatch(name string, rules map[string]struct{}) bool {
	for r := range rules {
		if r != "" && matches(name, r) {
			return true
		}
	}
	return false
}

// DomainIncluded reports an explicit domain or suffix override.
func (m *Matcher) DomainIncluded(domain string) bool {
	d := normalize(domain)
	_, exact := m.includeDomain[d]
	return d != "" && (exact || anyMatch(d, m.includeSuffix))
}

// DomainExcluded determines whether a domain should be omitted from checks.
func (m *Matcher) DomainExcluded(domain string) bool {
	d := normalize(domain)
	if d == "" {
		return true
	}
	if m.DomainIncluded(d) {
		return false
	}
	if _, ok := m.excludeDomain[d]; ok {
		return true
	}
	if anyMatch(d, m.excludeSuffix) {
		return true
	}
	parts := strings.Split(d, ".")
	if _, ok := m.excludeTLD[parts[len(parts)-1]]; ok {
		return true
	}
	return false
}

// IPIncluded reports whether an address is explicitly included by CIDR.
func (m *Matcher) IPIncluded(ip net.IP) bool {
	for _, n := range m.includeCIDR {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// IPExcluded tests explicit CIDR, special-use ranges, and configured GeoIP
// countries. A GeoIP exclusion applies to that address only.
func (m *Matcher) IPExcluded(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if m.IPIncluded(ip) {
		return false
	}
	for _, n := range m.excludeCIDR {
		if n.Contains(ip) {
			return true
		}
	}
	if isSpecial(ip) {
		return true
	}
	if m.geo != nil && len(m.countries) > 0 {
		if c, ok := m.geo.Country(ip); ok {
			_, found := m.countries[strings.ToUpper(c)]
			return found
		}
	}
	return false
}
func isSpecial(ip net.IP) bool {
	if ip4 := ip.To4(); ip4 != nil {
		blocks := []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4"}
		for _, b := range blocks {
			_, n, _ := net.ParseCIDR(b)
			if n.Contains(ip4) {
				return true
			}
		}
		return false
	}
	blocks := []string{"::/128", "::1/128", "::ffff:0:0/96", "64:ff9b:1::/48", "100::/64", "2001::/23", "2001:db8::/32", "2002::/16", "fc00::/7", "fe80::/10", "ff00::/8"}
	for _, b := range blocks {
		_, n, _ := net.ParseCIDR(b)
		if n.Contains(ip) {
			return true
		}
	}
	return false
}
