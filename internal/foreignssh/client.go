// Package foreignssh performs optional remote HTTPS checks over an existing SSH server.
package foreignssh

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"autodetect/internal/config"
	"autodetect/internal/verification"
)

type Result struct {
	HTTPStatus          int      `json:"http_status"`
	NodeReachable       bool     `json:"node_reachable"`
	PageState           string   `json:"page_state"`
	ResponseFingerprint string   `json:"response_fingerprint,omitempty"`
	Available           bool     `json:"available"`
	BlockPage           bool     `json:"block_page"`
	RegionalBlock       bool     `json:"regional_block"`
	BotChallenge        bool     `json:"bot_challenge"`
	FinalDomain         string   `json:"final_domain"`
	RedirectChain       []string `json:"redirect_chain"`
	Error               string   `json:"error,omitempty"`
}

type Client struct {
	Config config.ForeignSSHConfig
}

// probeScript runs on the configured SSH host using its existing Python 3
// installation. It has no persistent effects and deliberately ignores proxy
// environment variables. Each DNS result is checked and the validated address
// is pinned for the TLS connection to prevent a second, unchecked lookup.
const probeScript = `import hashlib, http.client, html.parser, ipaddress, json, socket, ssl, sys, time
from urllib.parse import urljoin, urlsplit, urlunsplit

MAX_BODY = 65536
MAX_REDIRECTS = 3
BLOCK_MARKERS = ("роскомнадзор", "доступ к ресурсу ограничен", "доступ к сайту ограничен", "сайт заблокирован", "access to this website has been blocked", "this site has been blocked", "access denied")
REGIONAL_MARKERS = ("not available in your country", "not available in your region", "unavailable in your country", "unavailable in your region", "due to your location", "due to sanctions", "сервис недоступен в вашей стране", "недоступен в вашем регионе", "недоступен из вашей страны", "доступ к ресурсу ограничен", "роскомнадзор")
BOT_MARKERS = ("cf-chl", "challenge-platform", "verify you are human", "just a moment")
STRONG_BOT_MARKERS = ("verify you are human", "just a moment", "checking your browser", "подтвердите, что вы человек", "проверка браузера")

class VisiblePage(html.parser.HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.hidden = 0
        self.visible = []
        self.headings = []
        self.heading = 0
        self.challenge_markup = False
    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag in ("script", "style", "noscript", "template"):
            self.hidden += 1
            return
        if self.hidden:
            return
        if tag in ("title", "h1", "h2"):
            self.heading += 1
        joined = " ".join([str(attrs.get(k, "")) for k in ("id", "class")]).lower()
        if any(marker in joined for marker in ("cf-chl", "challenge-form", "challenge-container")):
            self.challenge_markup = True
    def handle_endtag(self, tag):
        if tag in ("script", "style", "noscript", "template") and self.hidden:
            self.hidden -= 1
            return
        if tag in ("title", "h1", "h2") and self.heading:
            self.heading -= 1
    def handle_data(self, data):
        if not self.hidden and data.strip():
            value = data.strip().lower()
            self.visible.append(value)
            if self.heading:
                self.headings.append(value)

def inspect_page(body):
    page = VisiblePage()
    try:
        page.feed(body.decode("utf-8", "replace"))
    except Exception:
        pass
    text = " ".join(" ".join(page.visible).split())
    headings = " ".join(page.headings)
    challenge = page.challenge_markup or any(marker in headings for marker in STRONG_BOT_MARKERS)
    challenge = challenge or headings.strip() == "captcha" or "captcha required" in headings or "captcha verification" in headings
    challenge = challenge or (len(text) < 1200 and any(marker in text for marker in STRONG_BOT_MARKERS))
    denial = text if len(text) <= 12000 else headings
    block = challenge or any(marker in denial for marker in BLOCK_MARKERS)
    regional = any(marker in denial for marker in REGIONAL_MARKERS)
    return text, block, regional, challenge

def page_state(status, block, regional, challenge, complete=True):
    if not complete:
        return "incomplete"
    if challenge:
        return "challenge"
    if regional or status in (403, 451):
        return "access_denied"
    if status == 429:
        return "rate_limited"
    if 300 <= status < 400:
        return "redirect"
    if block:
        return "access_denied"
    if 200 <= status < 300:
        return "ok"
    if 400 <= status < 500 and status not in (403, 429, 451):
        return "page_error"
    if 500 <= status < 600:
        return "service_error"
    return "unknown"

ERROR_CODES = {"dns", "nonpublic_dns", "timeout", "invalid_redirect", "redirect_loop", "redirect_too_long",
               "too_many_redirects", "tcp_timeout", "connect_failed", "tls_certificate", "tls_timeout",
               "tls_failed", "http_timeout", "http_incomplete", "http_failed", "request_failed"}

def error_code(exc, phase):
    if isinstance(exc, ProbeError):
        value = str(exc)
        return value if value in ERROR_CODES else "request_failed"
    if isinstance(exc, (socket.timeout, TimeoutError)):
        if phase == "connect":
            return "tcp_timeout"
        if phase == "tls":
            return "tls_timeout"
        return "http_timeout"
    if phase == "body":
        return "http_incomplete"
    if phase == "http":
        return "http_failed"
    if phase == "tls":
        return "tls_failed"
    return "request_failed"

class ProbeError(Exception):
    pass

def remaining(deadline):
    value = deadline - time.monotonic()
    if value <= 0:
        raise ProbeError("timeout")
    return value

def public_addresses(host, deadline):
    try:
        infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except Exception:
        raise ProbeError("dns")
    addresses = []
    for info in infos:
        address = info[4][0].split("%", 1)[0]
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            raise ProbeError("dns")
        if not ip.is_global or ip.is_multicast:
            raise ProbeError("nonpublic_dns")
        if address not in addresses:
            addresses.append(address)
    if not addresses:
        raise ProbeError("dns")
    remaining(deadline)
    return addresses

class PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host, addresses, deadline, context):
        super().__init__(host, 443, timeout=remaining(deadline), context=context)
        self.addresses = addresses
        self.deadline = deadline
    def connect(self):
        last_error = None
        for index, address in enumerate(self.addresses):
            time_left = remaining(self.deadline)
            alternatives_left = len(self.addresses) - index
            attempt_budget = time_left / alternatives_left
            if len(self.addresses) > 1:
                attempt_budget = min(attempt_budget, 0.75)
            attempt_deadline = min(self.deadline, time.monotonic() + attempt_budget)
            raw = None
            try:
                try:
                    raw = socket.create_connection((address, 443), timeout=attempt_budget)
                except (socket.timeout, TimeoutError):
                    last_error = ProbeError("tcp_timeout")
                    continue
                except OSError:
                    last_error = ProbeError("connect_failed")
                    continue
                raw.settimeout(remaining(attempt_deadline))
                try:
                    self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
                except ssl.SSLCertVerificationError:
                    raw.close()
                    raise ProbeError("tls_certificate")
                except (socket.timeout, TimeoutError):
                    raw.close()
                    last_error = ProbeError("tls_timeout")
                    continue
                except ssl.SSLError:
                    raw.close()
                    last_error = ProbeError("tls_failed")
                    continue
                self.sock.settimeout(remaining(self.deadline))
                return
            except (OSError, ssl.SSLError) as exc:
                last_error = ProbeError("tls_timeout") if isinstance(exc, (socket.timeout, TimeoutError)) else ProbeError("tls_failed")
                if raw is not None:
                    raw.close()
        if last_error is not None:
            raise last_error
        raise ProbeError("connect")

def safe_url(url):
    parts = urlsplit(url)
    if parts.scheme.lower() != "https" or not parts.hostname or parts.username is not None or parts.password is not None:
        raise ProbeError("invalid_redirect")
    try:
        port = parts.port
    except ValueError:
        raise ProbeError("invalid_redirect")
    if port not in (None, 443):
        raise ProbeError("invalid_redirect")
    host = parts.hostname.encode("idna").decode("ascii").lower().rstrip(".")
    if not host or any(c in host for c in "\x00/\\"):
        raise ProbeError("invalid_redirect")
    path = parts.path or "/"
    request_target = path + (("?" + parts.query) if parts.query else "")
    display = urlunsplit(("https", host, path, "", ""))
    loop_key = urlunsplit(("https", host, path, parts.query, ""))
    return host, request_target, display, loop_key

def main():
    host = sys.argv[1]
    budget = float(sys.argv[2])
    deadline = time.monotonic() + budget
    context = ssl.create_default_context()
    chain = []
    seen = set()
    url = "https://" + host + "/"
    result = {"http_status": 0, "node_reachable": False, "page_state": "unknown", "available": False,
              "block_page": False, "regional_block": False, "bot_challenge": False,
              "final_domain": host, "redirect_chain": chain}
    try:
        for hop in range(MAX_REDIRECTS + 1):
            hostname, target, display, loop_key = safe_url(url)
            if loop_key in seen:
                raise ProbeError("redirect_loop")
            seen.add(loop_key)
            chain.append(display)
            result.update({"http_status": 0, "node_reachable": False, "page_state": "unknown", "available": False,
                           "block_page": False, "regional_block": False, "bot_challenge": False,
                           "response_fingerprint": "", "final_domain": hostname})
            addresses = public_addresses(hostname, deadline)
            conn = PinnedHTTPSConnection(hostname, addresses, deadline, context)
            try:
                phase = "http"
                conn.request("GET", target, headers={"User-Agent": "AutoDetect/1.0", "Accept": "*/*", "Accept-Encoding": "identity", "Connection": "close"})
                response = conn.getresponse()
                status = response.status
                result["http_status"] = status
                result["node_reachable"] = True
                location = response.getheader("Location")
                if location is not None and len(location) > 2048:
                    result["page_state"] = "incomplete"
                    result["error"] = "redirect_too_long"
                    print(json.dumps(result, ensure_ascii=True, separators=(",", ":")))
                    return
                if status in (301, 302, 303, 307, 308) and location:
                    if hop >= MAX_REDIRECTS:
                        result["page_state"] = "incomplete"
                        result["error"] = "too_many_redirects"
                        print(json.dumps(result, ensure_ascii=True, separators=(",", ":")))
                        return
                    url = urljoin(url, location)
                    continue
                phase = "body"
                body = response.read(MAX_BODY)
                visible, block, regional, challenge = inspect_page(body)
                result["response_fingerprint"] = hashlib.sha256(visible.encode("utf-8")).hexdigest() if visible else ""
                result["block_page"] = block
                result["regional_block"] = regional
                result["bot_challenge"] = challenge
                result["page_state"] = page_state(status, block, regional, challenge)
                result["available"] = result["page_state"] in ("ok", "page_error") and not block and not regional and not challenge
            except Exception as exc:
                result["available"] = False
                result["page_state"] = "incomplete" if result["node_reachable"] else "unknown"
                result["error"] = error_code(exc, phase)
            finally:
                conn.close()
            print(json.dumps(result, ensure_ascii=True, separators=(",", ":")))
            return
        raise ProbeError("too_many_redirects")
    except Exception as exc:
        message = error_code(exc, "request")
        result["error"] = message[:80]
        result["available"] = False
        result["page_state"] = "incomplete" if result["node_reachable"] else "unknown"
        print(json.dumps(result, ensure_ascii=True, separators=(",", ":")))

main()
`

// Check runs a bounded HTTPS probe over SSH. No service or files are installed
// on the remote host. Failures are unknown evidence, not blocking decisions.
func (c Client) Check(parent context.Context, rawDomain string) (Result, error) {
	var result Result
	if !c.Config.Enabled {
		return result, errors.New("foreign SSH disabled")
	}
	domain, err := verification.ValidateDomain(rawDomain)
	if err != nil {
		return result, err
	}
	ctx, cancel := context.WithTimeout(parent, time.Duration(c.Config.TimeoutSeconds)*time.Second)
	defer cancel()
	remoteTimeout := max(1, c.Config.TimeoutSeconds-1)
	remote := fmt.Sprintf("timeout %ds python3 - %s %d", remoteTimeout, domain, remoteTimeout)
	args := []string{"-F", "/dev/null", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=" + c.Config.KnownHostsPath, "-o", "ConnectTimeout=" + strconv.Itoa(c.Config.TimeoutSeconds)}
	args = append(args, "-i", c.Config.KeyPath, "-p", strconv.Itoa(c.Config.Port), "-l", c.Config.User, c.Config.Host, remote)
	cmd := exec.CommandContext(ctx, "ssh", args...)
	cmd.Stdin = strings.NewReader(probeScript)
	cmd.WaitDelay = 250 * time.Millisecond
	var stdout limitedOutput
	cmd.Stdout, cmd.Stderr = &stdout, io.Discard
	runErr := cmd.Run()
	result, parseErr := parseOutput(stdout.String())
	if parseErr == nil {
		if result.Error != "" || result.HTTPStatus == 0 {
			message := result.Error
			if message == "" {
				message = "no HTTP response"
			}
			return result, fmt.Errorf("foreign HTTPS probe inconclusive: %s", message)
		}
		return result, nil
	}
	if ctx.Err() != nil {
		return Result{}, ctx.Err()
	}
	if runErr != nil {
		return Result{}, errors.New("foreign SSH or HTTPS check failed")
	}
	return Result{}, parseErr
}

type limitedOutput struct{ bytes.Buffer }

func (b *limitedOutput) Write(p []byte) (int, error) {
	n := len(p)
	remaining := (64 << 10) - b.Len()
	if remaining > 0 {
		_, _ = b.Buffer.Write(p[:min(remaining, n)])
	}
	return n, nil
}

func availablePageStatus(status int) bool {
	if status >= 200 && status < 300 {
		return true
	}
	return status >= 400 && status < 500 && status != 403 && status != 429 && status != 451
}

func validPageState(state string) bool {
	switch state {
	case "ok", "page_error", "access_denied", "rate_limited", "service_error", "challenge", "redirect", "incomplete", "unknown":
		return true
	default:
		return false
	}
}

func validErrorCode(code string) bool {
	switch code {
	case "dns", "nonpublic_dns", "timeout", "invalid_redirect", "redirect_loop", "redirect_too_long", "too_many_redirects", "tcp_timeout", "connect_failed", "tls_certificate", "tls_timeout", "tls_failed", "http_timeout", "http_incomplete", "http_failed", "request_failed":
		return true
	default:
		return false
	}
}

func classifyPageState(status int, block, regional, challenge, incomplete bool) string {
	if incomplete {
		return "incomplete"
	}
	if challenge {
		return "challenge"
	}
	if regional || status == 403 || status == 451 {
		return "access_denied"
	}
	if status == 429 {
		return "rate_limited"
	}
	if status >= 300 && status < 400 {
		return "redirect"
	}
	if block {
		return "access_denied"
	}
	if status >= 200 && status < 300 {
		return "ok"
	}
	if availablePageStatus(status) {
		return "page_error"
	}
	if status >= 500 && status < 600 {
		return "service_error"
	}
	return "unknown"
}

func parseOutput(output string) (Result, error) {
	var result Result
	decoder := json.NewDecoder(strings.NewReader(strings.TrimSpace(output)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&result); err != nil {
		return Result{}, errors.New("invalid foreign HTTPS result")
	}
	if decoder.Decode(new(any)) != io.EOF {
		return Result{}, errors.New("invalid foreign HTTPS result")
	}
	if result.HTTPStatus != 0 && (result.HTTPStatus < 100 || result.HTTPStatus > 599) {
		return Result{}, errors.New("invalid foreign HTTPS status")
	}
	if result.HTTPStatus > 0 && !result.NodeReachable {
		return Result{}, errors.New("HTTP response without reachable node")
	}
	if result.NodeReachable && result.HTTPStatus == 0 {
		return Result{}, errors.New("reachable node without HTTP response")
	}
	if !validPageState(result.PageState) {
		return Result{}, errors.New("invalid foreign page state")
	}
	if result.Error != "" && !validErrorCode(result.Error) {
		return Result{}, errors.New("invalid foreign error code")
	}
	if result.ResponseFingerprint != "" {
		decoded, err := hex.DecodeString(result.ResponseFingerprint)
		if err != nil || len(decoded) != 32 || strings.ToLower(result.ResponseFingerprint) != result.ResponseFingerprint {
			return Result{}, errors.New("invalid foreign response fingerprint")
		}
	}
	incomplete := result.PageState == "incomplete"
	if incomplete && result.Error == "" {
		return Result{}, errors.New("incomplete page has no probe error")
	}
	if result.NodeReachable && result.Error != "" && !incomplete {
		return Result{}, errors.New("reachable response error is not marked incomplete")
	}
	expectedState := classifyPageState(result.HTTPStatus, result.BlockPage, result.RegionalBlock, result.BotChallenge, incomplete)
	if result.PageState != expectedState {
		return Result{}, errors.New("foreign page state contradicts HTTP evidence")
	}
	if result.Available && (!result.NodeReachable || !availablePageStatus(result.HTTPStatus) || result.BlockPage || result.BotChallenge || result.RegionalBlock || result.Error != "") {
		return Result{}, errors.New("inconsistent foreign HTTPS result")
	}
	if result.Available && result.PageState != "ok" && result.PageState != "page_error" {
		return Result{}, errors.New("available response has non-usable page state")
	}
	if result.NodeReachable && result.PageState == "unknown" {
		return Result{}, errors.New("reachable response has unknown page state")
	}
	if result.Error != "" && result.Available {
		return Result{}, errors.New("available response has probe error")
	}
	for _, entry := range result.RedirectChain {
		if !strings.HasPrefix(entry, "https://") || strings.ContainsAny(entry, "?#@\r\n") {
			return Result{}, errors.New("invalid foreign redirect chain")
		}
	}
	if result.FinalDomain != "" {
		if _, err := verification.ValidateDomain(result.FinalDomain); err != nil {
			return Result{}, errors.New("invalid foreign result domain")
		}
	}
	return result, nil
}
