package subscription

import (
	"gopkg.in/yaml.v3"
	"strings"
	"testing"
)

func TestApplyPreservesAndIsIdempotent(t *testing.T) {
	src := []byte("proxies:\n  - name: x\nproxy-groups:\n  - name: PROXY\n    type: select\n    proxies: [x]\ndns:\n  enable: true\nrules:\n  - DOMAIN,local,DIRECT\n  - MATCH,DIRECT\n")
	o := Options{BaseURL: "https://ad.test", ProxyGroup: "PROXY", Interval: 120, EnableIPs: true}
	a, e := Apply(src, o)
	if e != nil {
		t.Fatal(e)
	}
	b, e := Apply(a, o)
	if e != nil {
		t.Fatal(e)
	}
	var doc map[string]any
	if e = yaml.Unmarshal(b, &doc); e != nil {
		t.Fatal(e)
	}
	if !strings.Contains(string(b), "DOMAIN,local,DIRECT") || !strings.Contains(string(b), "MATCH,DIRECT") {
		t.Fatal(string(b))
	}
	rules := doc["rules"].([]any)
	if len(rules) != 5 {
		t.Fatalf("rules duplicated: %#v", rules)
	}
	if !strings.Contains(string(b), "autodetect-ips") {
		t.Fatal(string(b))
	}
}
func TestProviderConflict(t *testing.T) {
	src := []byte("proxy-groups: [{name: PROXY}]\nrule-providers:\n  autodetect-domains: {type: file}\nrules: [MATCH,DIRECT]\n")
	if _, e := Apply(src, Options{BaseURL: "https://ad.test"}); e == nil {
		t.Fatal("expected conflict")
	}
}

func TestApplyAcceptsExistingProviderWithReorderedFields(t *testing.T) {
	src := []byte("proxy-groups: [{name: PROXY}]\nrule-providers:\n  autodetect-domains:\n    behavior: domain\n    format: yaml\n    interval: 300\n    path: ./rules/autodetect-domains.yaml\n    type: http\n    url: https://rules.example/rules/proxy-domains.yaml\nrules:\n  - RULE-SET,autodetect-domains,PROXY\n  - MATCH,PROXY\n")
	out, err := Apply(src, Options{BaseURL: "https://rules.example", ProxyGroup: "PROXY", Interval: 300})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(out), "autodetect-domains:") != 1 {
		t.Fatalf("provider duplicated: %s", out)
	}
}

func TestApplyPreservesPriorityAndRequiresHTTPSURL(t *testing.T) {
	src := []byte("proxies: [{name: node}]\nproxy-groups: [{name: PROXY, type: select, proxies: [node]}]\ndns: {enable: true, enhanced-mode: redir-host}\nrules:\n - DOMAIN,manual.example,DIRECT\n - DOMAIN-SUFFIX,local,DIRECT\n - MATCH,DIRECT\n")
	out, e := Apply(src, Options{BaseURL: "https://rules.example", ProxyGroup: "PROXY"})
	if e != nil {
		t.Fatal(e)
	}
	s := string(out)
	a := strings.Index(s, "DOMAIN,manual.example,DIRECT")
	b := strings.Index(s, "RULE-SET,autodetect-domains,PROXY")
	direct := strings.Index(s, "RULE-SET,autodetect-direct,DIRECT")
	c := strings.Index(s, "MATCH,DIRECT")
	if !(direct >= 0 && direct < a && a < b && b < c) {
		t.Fatalf("priority order not preserved:\n%s", s)
	}
	for _, v := range []string{"proxies:", "proxy-groups:", "enhanced-mode: redir-host"} {
		if !strings.Contains(s, v) {
			t.Fatalf("lost %q:\n%s", v, s)
		}
	}
	if _, e = Apply(src, Options{BaseURL: "//evil"}); e == nil {
		t.Fatal("expected absolute URL validation")
	}
}

func TestDNSOverlayOptInPreservesPolicyAndFallbacks(t *testing.T) {
	src := []byte("proxy-groups: [{name: PROXY}]\ndns:\n  enable: false\n  enhanced-mode: fake-ip\n  nameserver: [9.9.9.9]\n  nameserver-policy: {'+.local': system}\nrules: [MATCH,DIRECT]\n")
	base := Options{BaseURL: "https://rules.example", ProxyGroup: "PROXY"}
	out, e := Apply(src, base)
	if e != nil {
		t.Fatal(e)
	}
	if strings.Contains(string(out), "https://dns.example/query") {
		t.Fatal("DNS unexpectedly changed while disabled")
	}
	base.EnableDNS = true
	base.DoHURL = "https://dns.example/dns-query"
	out, e = Apply(src, base)
	if e != nil {
		t.Fatal(e)
	}
	s := string(out)
	for _, v := range []string{"9.9.9.9", "https://dns.example/dns-query", "redir-host", "+.local", "direct-nameserver-follow-policy: true"} {
		if !strings.Contains(s, v) {
			t.Fatalf("missing %q:\n%s", v, s)
		}
	}
	var parsed struct {
		DNS struct {
			Nameserver []string `yaml:"nameserver"`
		} `yaml:"dns"`
	}
	if e := yaml.Unmarshal(out, &parsed); e != nil {
		t.Fatal(e)
	}
	if len(parsed.DNS.Nameserver) < 2 || parsed.DNS.Nameserver[0] != base.DoHURL || parsed.DNS.Nameserver[1] != "9.9.9.9" {
		t.Fatalf("DoH must be primary with original fallback: %#v", parsed.DNS.Nameserver)
	}
	base.DoHURL = "http://dns.example/query"
	if _, e = Apply(src, base); e == nil {
		t.Fatal("expected HTTPS validation")
	}
}
