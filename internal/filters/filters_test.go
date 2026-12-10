package filters

import (
	"net"
	"testing"
)

type geo map[string]string

func (g geo) Country(ip net.IP) (string, bool) { v, ok := g[ip.String()]; return v, ok }
func TestDomainDefaultsAndIDNA(t *testing.T) {
	m, e := New(Config{}, nil)
	if e != nil {
		t.Fatal(e)
	}
	for _, d := range []string{"site.ru", "пример.рф", "a.su"} {
		if !m.DomainExcluded(d) {
			t.Errorf("expected excluded: %s", d)
		}
	}
	if m.DomainExcluded("example.com") {
		t.Fatal("example.com excluded")
	}
}
func TestDomainIncludePrecedenceAndBoundaries(t *testing.T) {
	m, _ := New(Config{Exclude: ExcludeConfig{Domains: []string{"example.com"}}, Include: IncludeConfig{DomainSuffixes: []string{"api.example.com"}}}, nil)
	if m.DomainExcluded("v1.api.example.com") {
		t.Fatal("include should override")
	}
	if !m.DomainExcluded("example.com") {
		t.Fatal("exact excluded domain expected")
	}
	if m.DomainExcluded("notexample.com") {
		t.Fatal("domain boundary should not match")
	}
}
func TestIPSpecialIncludeGeoAndPerIP(t *testing.T) {
	ip := net.ParseIP("8.8.8.8")
	m, _ := New(Config{Exclude: ExcludeConfig{Countries: []string{"RU"}}, Include: IncludeConfig{CIDRs: []string{"192.168.1.1/32"}}}, geo{"8.8.8.8": "RU"})
	if !m.IPExcluded(ip) {
		t.Fatal("GeoIP exclusion expected")
	}
	if m.IPExcluded(net.ParseIP("192.168.1.1")) {
		t.Fatal("include CIDR should override")
	}
	if !m.IPExcluded(net.ParseIP("127.0.0.1")) {
		t.Fatal("loopback expected excluded")
	}
	if m.IPExcluded(net.ParseIP("1.1.1.1")) {
		t.Fatal("public address expected allowed")
	}
}
