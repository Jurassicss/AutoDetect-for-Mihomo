package subscription

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHandlerOverlayAuthAndPreservation(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Subscription-Userinfo", "upload=42; download=17")
		w.Header().Set("Profile-Update-Interval", "12")
		w.Header().Set("Profile-Web-Page-Url", "https://provider.example/profile")
		w.Header().Set("Content-Disposition", `attachment; filename="profile.yaml"`)
		w.Header().Set("Set-Cookie", "secret=bad")
		w.Header().Set("Authorization", "Bearer bad")
		w.Write([]byte("proxies: [{name: node}]\nproxy-groups: [{name: PROXY, type: select, proxies: [node]}]\nrules: [MATCH,DIRECT]\n"))
	}))
	defer upstream.Close()
	h := Handler{UpstreamURL: upstream.URL, Token: "secret", Options: Options{BaseURL: "https://rules.test"}}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/sub", nil))
	if w.Code != 401 {
		t.Fatal(w.Code)
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/sub?token=secret", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), "name: node") || !strings.Contains(w.Body.String(), "MATCH, DIRECT") {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	for k, want := range map[string]string{"Subscription-Userinfo": "upload=42; download=17", "Profile-Update-Interval": "12", "Profile-Web-Page-Url": "https://provider.example/profile", "Content-Disposition": `attachment; filename="profile.yaml"`} {
		if got := w.Header().Get(k); got != want {
			t.Errorf("%s=%q want %q", k, got, want)
		}
	}
	for _, k := range []string{"Set-Cookie", "Authorization", "Content-Length"} {
		if w.Header().Get(k) != "" {
			t.Errorf("forwarded unsafe header %s", k)
		}
	}
}
func TestHandlerRejectsOversize(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(strings.Repeat("x", 100))) }))
	defer s.Close()
	h := Handler{UpstreamURL: s.URL, Token: "x", MaxBytes: 20}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/?token=x", nil))
	if w.Code != 413 {
		t.Fatal(w.Code)
	}
}
