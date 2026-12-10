package detector

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

func TestIsPublic(t *testing.T) {
	for _, ip := range []string{"127.0.0.1", "10.1.2.3", "169.254.1.2", "100.64.1.2", "192.0.2.1", "198.18.0.1", "::1", "fc00::1", "fe80::1", "2001:db8::1"} {
		if isPublic(net.ParseIP(ip)) {
			t.Errorf("%s should be rejected", ip)
		}
	}
	for _, ip := range []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"} {
		if !isPublic(net.ParseIP(ip)) {
			t.Errorf("%s should be public", ip)
		}
	}
}

func TestClassifyDNSError(t *testing.T) {
	if got := classifyDNSError(&net.DNSError{IsNotFound: true}); got != "DNS NXDOMAIN" {
		t.Fatal(got)
	}
	if got := classifyDNSError(&net.DNSError{Err: "server misbehaving"}); got != "DNS SERVFAIL" {
		t.Fatal(got)
	}
}
func TestClassifyTransportErrors(t *testing.T) {
	if got := classifyNetworkError("TCP 443", &net.OpError{Op: "dial", Net: "tcp", Err: os.ErrDeadlineExceeded}); got != "TCP 443 timeout" {
		t.Fatalf("timeout: %s", got)
	}
	if got := classifyNetworkError("TCP 443", &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}); got != "TCP 443 connection refused" {
		t.Fatalf("refused: %s", got)
	}
	if got := classifyTLSError(&x509.UnknownAuthorityError{}); got != "TLS certificate error" {
		t.Fatal(got)
	}
}
func TestSafeRedirectLocationDoesNotPreserveOversizedValue(t *testing.T) {
	if got := safeLocation(" https://example.com/next "); got != "https://example.com/next" {
		t.Fatal(got)
	}
	if got := safeLocation(strings.Repeat("x", 3000)); got != "" {
		t.Fatalf("length=%d", len(got))
	}
}
func TestBlockPageDetection(t *testing.T) {
	if !looksLikeBlockPage([]byte("<html>Доступ к ресурсу ограничен</html>")) {
		t.Fatal("missed Russian block page")
	}
	if !looksLikeBlockPage([]byte("<html>Access Denied</html>")) {
		t.Fatal("missed English denial page")
	}
	if looksLikeBlockPage([]byte("<html>Example Domain</html>")) {
		t.Fatal("ordinary page flagged as blocked")
	}
	if !looksLikeRegionalBlock([]byte("Not available in your country")) || !looksLikeRegionalBlock([]byte("Доступ к ресурсу ограничен")) {
		t.Fatal("missed explicit regional denial")
	}
	if looksLikeRegionalBlock([]byte("Access denied - captcha")) {
		t.Fatal("generic denial flagged as regional")
	}
}
func TestRejectInvalidDomainWithoutNetwork(t *testing.T) {
	r := (Checker{}).Check(context.Background(), "http://127.0.0.1")
	if r.Error == "" || r.Classification != "uncertain" {
		t.Fatalf("unexpected result: %#v", r)
	}
}

func TestRedirectChainChecksLandingPageAndPreservesOriginalDomain(t *testing.T) {
	start, _ := url.Parse("https://login.example.com/")
	var visited []string
	result := checkRedirectChain(context.Background(), start, func(_ context.Context, u *url.URL) Result {
		visited = append(visited, u.String())
		if len(visited) == 1 {
			return Result{TLS: true, HTTPStatus: 308, RedirectLocation: "https://app.example.com/login?token=private#section"}
		}
		return Result{TLS: true, HTTPStatus: 403, Addresses: []string{"1.1.1.1"}}
	})
	if len(visited) != 2 || visited[1] != "https://app.example.com/login?token=private" {
		t.Fatalf("requests: %v", visited)
	}
	if result.HTTPStatus != 403 || result.Domain != "login.example.com" || result.FinalDomain != "app.example.com" || result.Addresses[0] != "1.1.1.1" {
		t.Fatalf("landing page lost: %+v", result)
	}
	if len(result.RedirectChain) != 2 || strings.Contains(strings.Join(result.RedirectChain, " "), "private") || strings.Contains(result.FinalURL, "token") {
		t.Fatalf("unsafe diagnostics: %+v", result)
	}
}
func TestRedirectSafetyAndLoopLimits(t *testing.T) {
	start, _ := url.Parse("https://www.example.com/")
	for _, location := range []string{"http://example.com/", "https://127.0.0.1/", "https://10.0.0.1/", "https://[::1]/", "https://user:pass@example.com/", "https://example.com:8443/", "https://private.local/"} {
		t.Run(location, func(t *testing.T) {
			calls := 0
			r := checkRedirectChain(context.Background(), start, func(context.Context, *url.URL) Result {
				calls++
				return Result{HTTPStatus: 302, RedirectLocation: location}
			})
			if calls != 1 || r.Error == "" {
				t.Fatalf("unsafe hop attempted: %+v calls=%d", r, calls)
			}
		})
	}
	for _, loop := range []bool{false, true} {
		calls := 0
		r := checkRedirectChain(context.Background(), start, func(context.Context, *url.URL) Result {
			calls++
			location := "https://www.example.com/"
			if !loop {
				location += "?step=" + strings.Repeat("x", calls)
			}
			return Result{HTTPStatus: 302, RedirectLocation: location}
		})
		if r.Error == "" || calls > 4 {
			t.Fatalf("redirects not bounded: %+v calls=%d", r, calls)
		}
	}
}
func TestChallengeDetection(t *testing.T) {
	if !looksLikeBotChallenge([]byte("<title>Just a moment</title>")) || !looksLikeBotChallenge([]byte("Verify you are human")) {
		t.Fatal("missed challenge")
	}
	if looksLikeBotChallenge([]byte("<title>Welcome</title>")) {
		t.Fatal("ordinary page flagged")
	}
}

func TestTCPTimeoutLeavesBudgetForHTTPFallback(t *testing.T) {
	parent, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	tcp, tcpCancel := tcpAttemptContext(parent)
	defer tcpCancel()
	<-tcp.Done()
	if parent.Err() != nil {
		t.Fatal("TCP443 exhausted the shared budget before HTTP80 fallback")
	}
	if deadline, _ := parent.Deadline(); time.Until(deadline) <= 0 {
		t.Fatal("HTTP80 has no remaining budget")
	}
}
func TestAddressTimeoutLeavesNextAddressBudget(t *testing.T) {
	parent, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	first, firstCancel := addressAttemptContext(parent, 3)
	defer firstCancel()
	<-first.Done()
	if parent.Err() != nil {
		t.Fatal("first IP exhausted budget for alternative addresses")
	}
}
func TestOverlongRedirectIsRejectedBeforeNextRequest(t *testing.T) {
	start, _ := url.Parse("https://example.com/")
	if _, err := nextTarget(start, "https://example.com/"+strings.Repeat("a", 2048)); err == nil {
		t.Fatal("oversized redirect accepted")
	}
	if got := safeLocation("https://example.com/" + strings.Repeat("a", 2048)); got != "" {
		t.Fatal("oversized URL was truncated into a different target")
	}
}

func TestChallengeAndDenialMentionsAreNotBlockPages(t *testing.T) {
	for _, body := range []string{
		`<html><head><title>Welcome</title><script>var message="captcha access denied verify you are human";</script><link href="/captcha.css"></head><body>Documentation: captcha products and access controls</body></html>`,
		`<title>Documentation</title><h1>CAPTCHA integration guide</h1><p>Learn to integrate our product</p>`,
	} {
		if looksLikeBotChallenge([]byte(body)) || looksLikeBlockPage([]byte(body)) {
			t.Fatalf("normal content classified as block: %s", body)
		}
	}
	for _, body := range []string{`<title>Just a moment...</title><div id="challenge-form">Please wait</div>`, `<h1>Verify you are human</h1>`} {
		if !looksLikeBotChallenge([]byte(body)) {
			t.Fatalf("challenge missed: %s", body)
		}
	}
}
