// Package verification contains the outcomes and evidence for regional checks.
package verification

import (
	"errors"
	"net"
	"regexp"
	"strings"

	"golang.org/x/net/idna"
)

type Outcome uint8

const (
	Inconclusive Outcome = iota
	Reachable
	Blocked
	GeoRestricted
	GeoSuspect
)

type Evidence struct {
	ResponseFingerprint string   `json:"response_fingerprint,omitempty"`
	Reason              string   `json:"reason,omitempty"`
	ReasonCode          string   `json:"reason_code,omitempty"`
	NodeReachable       bool     `json:"node_reachable,omitempty"`
	PageState           string   `json:"page_state,omitempty"`
	Source              string   `json:"source,omitempty"`
	Country             string   `json:"country"`
	ASN                 int      `json:"asn,omitempty"`
	Status              string   `json:"status"`
	HTTPStatus          int      `json:"http_status,omitempty"`
	FailureSource       string   `json:"failure_source,omitempty"`
	BlockPage           bool     `json:"block_page,omitempty"`
	RegionalBlock       bool     `json:"regional_block,omitempty"`
	BotChallenge        bool     `json:"bot_challenge,omitempty"`
	FinalDomain         string   `json:"final_domain,omitempty"`
	RedirectChain       []string `json:"redirect_chain,omitempty"`
}

var validDomain = regexp.MustCompile(`(?i)^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

// ValidateDomain normalizes a public hostname before it enters the queue or
// is passed to the optional SSH command.
func ValidateDomain(domain string) (string, error) {
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	ascii, err := idna.Lookup.ToASCII(domain)
	if err != nil {
		return "", errors.New("invalid public domain")
	}
	domain = strings.ToLower(ascii)
	if len(domain) > 253 || !validDomain.MatchString(domain) {
		return "", errors.New("invalid public domain")
	}
	for _, label := range strings.Split(domain, ".") {
		if strings.HasPrefix(label, "xn--") && len(label) < 5 {
			return "", errors.New("invalid internationalized domain")
		}
	}
	if net.ParseIP(domain) != nil {
		return "", errors.New("target must be a public DNS name")
	}
	for _, suffix := range []string{"localhost", "local", "lan", "home.arpa", "internal", "invalid", "test", "example"} {
		if domain == suffix || strings.HasSuffix(domain, "."+suffix) {
			return "", errors.New("target must be a public DNS name")
		}
	}
	return domain, nil
}
