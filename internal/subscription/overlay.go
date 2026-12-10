// Package subscription adds AutoDetect providers to an existing Mihomo configuration.
package subscription

import (
	"bytes"
	"fmt"
	"net/url"
	"reflect"
	"strings"

	"gopkg.in/yaml.v3"
)

type Options struct {
	BaseURL    string
	DoHURL     string
	EnableDNS  bool
	ProxyGroup string
	Interval   int
	EnableIPs  bool
}

// Apply overlays AutoDetect rule providers while retaining all unrelated YAML nodes.
func Apply(src []byte, o Options) ([]byte, error) {
	if strings.TrimSpace(string(src)) == "" {
		return nil, fmt.Errorf("empty config")
	}
	u, err := url.Parse(o.BaseURL)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, fmt.Errorf("base URL must be an absolute HTTP(S) URL")
	}
	o.BaseURL = strings.TrimRight(o.BaseURL, "/")
	if o.ProxyGroup == "" {
		o.ProxyGroup = "PROXY"
	}
	if o.Interval <= 0 {
		o.Interval = 300
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(src, &doc); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("config root must be a mapping")
	}
	root := doc.Content[0]
	if o.EnableDNS {
		dnsURL, err := url.Parse(o.DoHURL)
		if err != nil || dnsURL.Scheme != "https" || dnsURL.Host == "" || dnsURL.User != nil || dnsURL.Fragment != "" {
			return nil, fmt.Errorf("DoH URL must be an absolute HTTPS URL")
		}
		if strings.EqualFold(dnsURL.Hostname(), u.Hostname()) && dnsURL.Port() == u.Port() && dnsURL.Path == "" {
			return nil, fmt.Errorf("DoH URL cannot point to the subscription overlay")
		}
		if err := overlayDNS(root, o.DoHURL); err != nil {
			return nil, err
		}
	}
	if !hasProxyGroup(mapping(root, "proxy-groups", false), o.ProxyGroup) {
		return nil, fmt.Errorf("proxy group %q is not defined", o.ProxyGroup)
	}
	providers := mapping(root, "rule-providers", true)
	rules := mapping(root, "rules", false)
	if rules == nil {
		return nil, fmt.Errorf("rules must be a sequence")
	}
	if rules.Kind != yaml.SequenceNode {
		return nil, fmt.Errorf("rules must be a sequence")
	}
	providersToAdd := []struct {
		name                string
		url, behavior, path string
	}{
		{"autodetect-direct", o.BaseURL + "/rules/direct-domains.yaml", "domain", "./rules/autodetect-direct.yaml"},
		{"autodetect-domains", o.BaseURL + "/rules/proxy-domains.yaml", "domain", "./rules/autodetect-domains.yaml"},
	}
	if o.EnableIPs {
		providersToAdd = append(providersToAdd, struct {
			name                string
			url, behavior, path string
		}{"autodetect-ips", o.BaseURL + "/rules/proxy-ips.yaml", "ipcidr", "./rules/autodetect-ips.yaml"})
	}
	for _, p := range providersToAdd {
		candidate := providerNode(p.url, p.behavior, p.path, o.Interval)
		if existing := mapValue(providers, p.name); existing != nil {
			if !equalNode(existing, candidate) {
				return nil, fmt.Errorf("rule-provider %q already exists with different settings", p.name)
			}
		} else {
			providers.Content = append(providers.Content, scalar(p.name), candidate)
		}
	}
	// Remove prior managed rules, then place them immediately before the final MATCH.
	filtered := make([]*yaml.Node, 0, len(rules.Content))
	for _, n := range rules.Content {
		v := strings.ToUpper(strings.TrimSpace(nodeString(n)))
		if strings.HasPrefix(v, "RULE-SET,AUTODETECT-DIRECT,") || strings.HasPrefix(v, "RULE-SET,AUTODETECT-DOMAINS,") || strings.HasPrefix(v, "RULE-SET,AUTODETECT-IPS,") {
			continue
		}
		filtered = append(filtered, n)
	}
	managed := []*yaml.Node{scalar("RULE-SET,autodetect-domains," + o.ProxyGroup)}
	if o.EnableIPs {
		managed = append(managed, scalar("RULE-SET,autodetect-ips,"+o.ProxyGroup))
	}
	idx := len(filtered)
	for i, n := range filtered {
		if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(nodeString(n))), "MATCH,") {
			idx = i
			break
		}
	}
	out := []*yaml.Node{scalar("RULE-SET,autodetect-direct,DIRECT")}
	out = append(out, filtered[:idx]...)
	out = append(out, managed...)
	out = append(out, filtered[idx:]...)
	rules.Content = out
	var b bytes.Buffer
	enc := yaml.NewEncoder(&b)
	enc.SetIndent(2)
	if err := enc.Encode(&doc); err != nil {
		return nil, err
	}
	_ = enc.Close()
	return b.Bytes(), nil
}
func overlayDNS(root *yaml.Node, dohURL string) error {
	dns := mapping(root, "dns", true)
	if dns.Kind != yaml.MappingNode {
		return fmt.Errorf("dns must be a mapping")
	}
	set := func(key string, value *yaml.Node) {
		for i := 0; i+1 < len(dns.Content); i += 2 {
			if nodeString(dns.Content[i]) == key {
				dns.Content[i+1] = value
				return
			}
		}
		dns.Content = append(dns.Content, scalar(key), value)
	}
	set("enable", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: "true"})
	set("enhanced-mode", scalar("redir-host"))
	if mapValue(dns, "default-nameserver") == nil {
		set("default-nameserver", &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Content: []*yaml.Node{scalar("1.1.1.1"), scalar("8.8.8.8")}})
	}
	if mapValue(dns, "proxy-server-nameserver") == nil {
		set("proxy-server-nameserver", &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Content: []*yaml.Node{scalar("https://1.1.1.1/dns-query"), scalar("https://dns.google/dns-query")}})
	}
	for _, key := range []string{"nameserver", "direct-nameserver"} {
		old := mapValue(dns, key)
		seq := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		seq.Content = append(seq.Content, scalar(dohURL))
		if old != nil {
			if old.Kind != yaml.SequenceNode {
				return fmt.Errorf("dns.%s must be a sequence", key)
			}
			for _, n := range old.Content {
				if nodeString(n) != dohURL {
					seq.Content = append(seq.Content, n)
				}
			}
		} else {
			seq.Content = append(seq.Content, scalar("1.1.1.1"), scalar("8.8.8.8"))
		}
		set(key, seq)
	}
	set("direct-nameserver-follow-policy", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: "true"})
	return nil
}
func hasProxyGroup(groups *yaml.Node, name string) bool {
	if groups == nil || groups.Kind != yaml.SequenceNode {
		return false
	}
	for _, g := range groups.Content {
		if nodeString(mapValue(g, "name")) == name {
			return true
		}
	}
	return false
}
func mapping(root *yaml.Node, key string, create bool) *yaml.Node {
	if n := mapValue(root, key); n != nil {
		return n
	}
	if !create {
		return nil
	}
	n := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	root.Content = append(root.Content, scalar(key), n)
	return n
}
func mapValue(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if nodeString(m.Content[i]) == key {
			return m.Content[i+1]
		}
	}
	return nil
}
func scalar(v string) *yaml.Node { return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: v} }
func providerNode(url, behavior, path string, interval int) *yaml.Node {
	return &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Content: []*yaml.Node{scalar("type"), scalar("http"), scalar("behavior"), scalar(behavior), scalar("format"), scalar("yaml"), scalar("url"), scalar(url), scalar("path"), scalar(path), scalar("interval"), {Kind: yaml.ScalarNode, Tag: "!!int", Value: fmt.Sprint(interval)}}}
}
func nodeString(n *yaml.Node) string {
	if n == nil {
		return ""
	}
	return n.Value
}
func equalNode(a, b *yaml.Node) bool {
	var av, bv any
	if err := a.Decode(&av); err != nil {
		return false
	}
	if err := b.Decode(&bv); err != nil {
		return false
	}
	return reflect.DeepEqual(av, bv)
}
