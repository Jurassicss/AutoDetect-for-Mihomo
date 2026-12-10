package subscription

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Handler fetches one configured upstream subscription and adds providers.
// The upstream URL is fixed in configuration; requests cannot select a target.
type Handler struct {
	UpstreamURL, Token string
	Options            Options
	Client             *http.Client
	MaxBytes           int64
}

func (h Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		w.Header().Set("Allow", "GET")
		http.Error(w, "method not allowed", 405)
		return
	}
	if h.Token == "" || r.URL.Query().Get("token") != h.Token {
		http.Error(w, "unauthorized", 401)
		return
	}
	u, e := url.Parse(h.UpstreamURL)
	if e != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		http.Error(w, "subscription unavailable", 503)
		return
	}
	client := h.Client
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	req, e := http.NewRequestWithContext(r.Context(), http.MethodGet, u.String(), nil)
	if e != nil {
		http.Error(w, "subscription unavailable", 503)
		return
	}
	req.Header.Set("Accept", "application/yaml, text/yaml, text/plain")
	resp, e := client.Do(req)
	if e != nil {
		http.Error(w, "subscription unavailable", 502)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		http.Error(w, "subscription unavailable", 502)
		return
	}
	// Retain the standard subscription metadata clients use, while deliberately
	// excluding credentials, cookies, hop-by-hop headers, and body length.
	for _, key := range []string{"Subscription-Userinfo", "Profile-Update-Interval", "Profile-Web-Page-Url"} {
		for _, value := range resp.Header.Values(key) {
			w.Header().Add(key, value)
		}
	}
	if disposition := resp.Header.Get("Content-Disposition"); safeDisposition(disposition) {
		w.Header().Set("Content-Disposition", disposition)
	}
	max := h.MaxBytes
	if max <= 0 || max > 8<<20 {
		max = 8 << 20
	}
	src, e := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if e != nil || int64(len(src)) > max {
		http.Error(w, "subscription too large", 413)
		return
	}
	out, e := Apply(src, h.Options)
	if e != nil {
		http.Error(w, "invalid subscription", 502)
		return
	}
	w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(out)
}

func safeDisposition(value string) bool {
	if value == "" {
		return false
	}
	for _, r := range value {
		if r < 0x20 || r > 0x7e {
			return false
		}
	}
	return true
}

// OverlayURL appends the DoH-compatible token parameter to a subscription URL.
func OverlayURL(base, token string) string {
	sep := "?"
	if strings.Contains(base, "?") {
		sep = "&"
	}
	return base + sep + "token=" + url.QueryEscape(token)
}
