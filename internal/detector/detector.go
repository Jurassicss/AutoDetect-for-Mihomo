// Package detector performs bounded outbound checks against public hosts.
package detector

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"autodetect/internal/verification"
)

type Result struct {
	ResponseFingerprint string        `json:"response_fingerprint,omitempty"`
	NodeReachable       bool          `json:"node_reachable,omitempty"`
	PageState           string        `json:"page_state,omitempty"`
	Domain              string        `json:"domain"`
	Addresses           []string      `json:"addresses,omitempty"`
	TCP443              bool          `json:"tcp_443"`
	TLS                 bool          `json:"tls"`
	HTTPStatus          int           `json:"http_status,omitempty"`
	BlockPage           bool          `json:"block_page,omitempty"`
	RegionalBlock       bool          `json:"regional_block,omitempty"`
	BotChallenge        bool          `json:"bot_challenge,omitempty"`
	FinalDomain         string        `json:"final_domain,omitempty"`
	FinalURL            string        `json:"final_url,omitempty"`
	RedirectChain       []string      `json:"redirect_chain,omitempty"`
	RedirectLocation    string        `json:"redirect_location,omitempty"`
	DNSStatus           string        `json:"dns_status,omitempty"`
	TCP80               bool          `json:"tcp_80"`
	ResponseTime        time.Duration `json:"response_time"`
	Error               string        `json:"error,omitempty"`
	Classification      string        `json:"classification"`
}
type Checker struct {
	Timeout  time.Duration
	MaxBody  int64
	Resolver *net.Resolver
}

func (c Checker) Check(ctx context.Context, domain string) Result {
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if domain == "" || strings.ContainsAny(domain, "/\\:@") {
		return Result{Domain: domain, Error: "invalid domain", Classification: "uncertain"}
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return checkRedirectChain(ctx, &url.URL{Scheme: "https", Host: domain, Path: "/"}, c.checkURL)
}
func (c Checker) checkURL(ctx context.Context, target *url.URL) Result {
	r := Result{Domain: target.Hostname(), Classification: "uncertain"}
	if r.Domain == "" || strings.ContainsAny(r.Domain, "/\\:@") {
		r.Error = "invalid domain"
		return r
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	limit := c.MaxBody
	if limit <= 0 {
		limit = 64 << 10
	}
	parentCtx := ctx
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	resolver := c.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	ips, err := resolver.LookupIPAddr(ctx, r.Domain)
	if err != nil || len(ips) == 0 {
		r.DNSStatus = classifyDNSError(err)
		r.Error = r.DNSStatus
		return r
	}
	for _, v := range ips {
		if !isPublic(v.IP) {
			r.Error = "DNS resolved to a non-public address"
			return r
		}
		r.Addresses = append(r.Addresses, v.IP.String())
	}
	// Pin validated DNS answers so a second lookup cannot rebind the target.
	var dialer net.Dialer
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, e := net.SplitHostPort(address)
		if e != nil {
			return nil, e
		}
		if !strings.EqualFold(host, r.Domain) {
			return nil, fmt.Errorf("unexpected host")
		}
		var last error
		for i, ip := range ips {
			attemptCtx, cancel := addressAttemptContext(ctx, len(ips)-i)
			conn, e := dialer.DialContext(attemptCtx, network, net.JoinHostPort(ip.IP.String(), port))
			cancel()
			if e == nil {
				return conn, nil
			}
			last = e
		}
		return nil, last
	}
	start := time.Now()
	tcpCtx, tcpCancel := tcpAttemptContext(ctx)
	conn, err := dial(tcpCtx, "tcp", net.JoinHostPort(r.Domain, "443"))
	tcpCancel()
	r.ResponseTime = time.Since(start)
	if err != nil {
		r.Error = classifyNetworkError("TCP 443", err)
		// Reserve part of the shared budget for HTTP-only detection; a timed
		// out 443 connection must not erase the port-80 fallback evidence.
		fallbackCtx, fallbackCancel := context.WithTimeout(parentCtx, timeout)
		defer fallbackCancel()
		checkHTTP80(fallbackCtx, &r, dial, limit, timeout)
		return r
	}
	r.TCP443 = true
	tlsConn := tls.Client(conn, &tls.Config{ServerName: r.Domain, MinVersion: tls.VersionTLS12})
	_ = tlsConn.SetDeadline(time.Now().Add(timeout))
	if err = tlsConn.HandshakeContext(ctx); err != nil {
		r.Error = classifyTLSError(err)
		_ = conn.Close()
		return r
	}
	r.TLS = true
	_ = tlsConn.Close()
	transport := &http.Transport{DialContext: dial, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, TLSHandshakeTimeout: timeout, ResponseHeaderTimeout: timeout, DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 16 << 10}
	client := &http.Client{Transport: transport, Timeout: timeout, CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }}
	u := *target
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	req.Header.Set("User-Agent", "AutoDetect/1.0")
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Set("Accept", "*/*")
	start = time.Now()
	resp, err := client.Do(req)
	r.ResponseTime = time.Since(start)
	if err != nil {
		r.Error = "HTTP request failed"
		transport.CloseIdleConnections()
		return r
	}
	r.HTTPStatus = resp.StatusCode
	r.NodeReachable = true
	r.PageState = verification.PageState(r.HTTPStatus)
	r.RedirectLocation = safeLocation(resp.Header.Get("Location"))
	if len(strings.TrimSpace(resp.Header.Get("Location"))) > 2048 {
		r.Error = "redirect location too long"
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, limit))
	if readErr != nil {
		r.Error = "HTTP response incomplete"
	}
	if visible, _, _ := pageSignals(body); visible != "" {
		r.ResponseFingerprint = fmt.Sprintf("%x", sha256.Sum256([]byte(visible)))
	}
	r.BlockPage = looksLikeBlockPage(body)
	r.RegionalBlock = looksLikeRegionalBlock(body)
	r.BotChallenge = looksLikeBotChallenge(body)
	if r.BotChallenge {
		r.PageState = "challenge"
	} else if r.RegionalBlock || r.BlockPage {
		r.PageState = "access_denied"
	}
	if r.Error != "" {
		r.PageState = "incomplete"
	}
	_ = resp.Body.Close()
	transport.CloseIdleConnections()
	// 403/429 alone are ambiguous and cannot establish blocking.
	if r.Error != "" || r.BotChallenge || resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests || r.BlockPage {
		r.Classification = "uncertain"
	} else {
		r.Classification = "observed"
	}
	return r
}

func checkHTTP80(ctx context.Context, r *Result, dial func(context.Context, string, string) (net.Conn, error), limit int64, timeout time.Duration) {
	conn, err := dial(ctx, "tcp", net.JoinHostPort(r.Domain, "80"))
	if err != nil {
		return
	}
	r.TCP80 = true
	_ = conn.Close()
	transport := &http.Transport{DialContext: dial, TLSHandshakeTimeout: timeout, ResponseHeaderTimeout: timeout, DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 16 << 10}
	client := &http.Client{Transport: transport, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	u := url.URL{Scheme: "http", Host: r.Domain, Path: "/"}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	req.Header.Set("User-Agent", "AutoDetect/1.0")
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Set("Accept", "*/*")
	resp, err := client.Do(req)
	if err != nil {
		transport.CloseIdleConnections()
		return
	}
	r.HTTPStatus = resp.StatusCode
	r.NodeReachable = true
	r.PageState = verification.PageState(r.HTTPStatus)
	r.RedirectLocation = safeLocation(resp.Header.Get("Location"))
	if len(strings.TrimSpace(resp.Header.Get("Location"))) > 2048 {
		r.Error = "redirect location too long"
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, limit))
	if readErr != nil {
		r.Error = "HTTP response incomplete"
	}
	if visible, _, _ := pageSignals(body); visible != "" {
		r.ResponseFingerprint = fmt.Sprintf("%x", sha256.Sum256([]byte(visible)))
	}
	r.BlockPage = looksLikeBlockPage(body)
	r.RegionalBlock = looksLikeRegionalBlock(body)
	r.BotChallenge = looksLikeBotChallenge(body)
	if r.BotChallenge {
		r.PageState = "challenge"
	} else if r.RegionalBlock || r.BlockPage {
		r.PageState = "access_denied"
	}
	if readErr != nil || len(strings.TrimSpace(resp.Header.Get("Location"))) > 2048 {
		r.PageState = "incomplete"
	}
	_ = resp.Body.Close()
	transport.CloseIdleConnections()
	if resp.StatusCode != http.StatusForbidden && resp.StatusCode != http.StatusTooManyRequests && !r.BlockPage {
		r.Classification = "observed"
	}
}
func safeLocation(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 2048 {
		return ""
	}
	return s
}
func classifyDNSError(err error) string {
	if err == nil {
		return "DNS empty response"
	}
	var de *net.DNSError
	if errors.As(err, &de) {
		if de.IsNotFound {
			return "DNS NXDOMAIN"
		}
		if de.IsTemporary || strings.Contains(strings.ToLower(de.Err), "server misbehaving") {
			return "DNS SERVFAIL"
		}
		return "DNS lookup error"
	}
	return "DNS lookup error"
}
func classifyNetworkError(label string, err error) string {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return label + " timeout"
	}
	var oe *net.OpError
	if errors.As(err, &oe) {
		if strings.Contains(strings.ToLower(oe.Err.Error()), "reset") {
			return label + " connection reset"
		}
		if strings.Contains(strings.ToLower(oe.Err.Error()), "refused") {
			return label + " connection refused"
		}
	}
	return label + " connection failed"
}
func classifyTLSError(err error) string {
	var certErr x509.UnknownAuthorityError
	var certErrPtr *x509.UnknownAuthorityError
	var hostnameErr x509.HostnameError
	if errors.As(err, &certErr) || errors.As(err, &certErrPtr) || errors.As(err, &hostnameErr) {
		return "TLS certificate error"
	}
	return classifyNetworkError("TLS handshake", err)
}
func isPublic(ip net.IP) bool {
	if ip == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return false
	}
	blocked := []string{"100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "2001:db8::/32", "2001:10::/28"}
	for _, s := range blocked {
		_, n, _ := net.ParseCIDR(s)
		if n.Contains(ip) {
			return false
		}
	}
	return true
}

// nextTarget accepts only certificate-verified HTTPS targets on the default port.
// Every new hostname is resolved and public-IP pinned again by checkURL.
func nextTarget(current *url.URL, location string) (*url.URL, error) {
	if len(location) > 2048 {
		return nil, errors.New("redirect location too long")
	}
	ref, err := url.Parse(location)
	if err != nil {
		return nil, errors.New("invalid redirect URL")
	}
	next := current.ResolveReference(ref)
	if next.Scheme != "https" || next.User != nil || (next.Port() != "" && next.Port() != "443") || next.Hostname() == "" {
		return nil, errors.New("unsafe redirect target")
	}
	host := next.Hostname()
	if ip := net.ParseIP(host); ip != nil {
		if !isPublic(ip) {
			return nil, errors.New("non-public redirect target")
		}
	} else {
		host, err = verification.ValidateDomain(host)
		if err != nil {
			return nil, errors.New("invalid redirect hostname")
		}
	}
	next.Host = host
	if strings.Contains(host, ":") {
		next.Host = "[" + host + "]"
	}
	next.Fragment = ""
	return next, nil
}
func safeURL(u *url.URL) string {
	copy := *u
	copy.RawQuery = ""
	copy.Fragment = ""
	copy.User = nil
	return copy.String()
}
func checkRedirectChain(ctx context.Context, start *url.URL, check func(context.Context, *url.URL) Result) Result {
	original := start.Hostname()
	current := start
	seen := map[string]bool{}
	var chain []string
	for hop := 0; ; hop++ {
		seen[current.String()] = true
		chain = append(chain, safeURL(current))
		result := check(ctx, current)
		result.Domain = original
		result.FinalDomain = current.Hostname()
		result.FinalURL = safeURL(current)
		if len(chain) > 1 {
			result.RedirectChain = append([]string(nil), chain...)
		}
		if result.Error != "" || !isRedirect(result.HTTPStatus) || result.RedirectLocation == "" {
			return result
		}
		if hop >= 3 {
			result.Error = "redirect limit exceeded"
			result.PageState = "incomplete"
			result.Classification = "uncertain"
			return result
		}
		next, err := nextTarget(current, result.RedirectLocation)
		if err != nil {
			result.Error = err.Error()
			result.PageState = "incomplete"
			result.Classification = "uncertain"
			return result
		}
		if seen[next.String()] {
			result.Error = "redirect loop"
			result.PageState = "incomplete"
			result.Classification = "uncertain"
			return result
		}
		current = next
	}
}
func isRedirect(status int) bool {
	switch status {
	case 301, 302, 303, 307, 308:
		return true
	}
	return false
}

// A slow first address must leave time for other validated DNS answers.
func addressAttemptContext(ctx context.Context, left int) (context.Context, context.CancelFunc) {
	if deadline, ok := ctx.Deadline(); ok && left > 1 {
		return context.WithTimeout(ctx, time.Until(deadline)/time.Duration(left))
	}
	return context.WithCancel(ctx)
}

// Keep a fifth of the shared budget for the HTTP-only-site fallback.
func tcpAttemptContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if deadline, ok := ctx.Deadline(); ok {
		return context.WithTimeout(ctx, time.Until(deadline)*4/5)
	}
	return context.WithCancel(ctx)
}
