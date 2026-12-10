package probe

import (
	"autodetect/internal/detector"
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNewClientRequiresVerifiedHTTPS(t *testing.T) {
	if _, err := NewClient(Config{ControllerURL: "http://controller.local", ProbeID: "p1", Token: "secret"}, detector.Checker{}); err == nil {
		t.Fatal("expected plaintext rejection")
	}
	if _, err := NewClient(Config{ControllerURL: "http://controller.local", ProbeID: "p1", Token: "secret", TLSConfig: &tls.Config{}}, detector.Checker{}); err == nil {
		t.Fatal("custom TLS config must not permit an HTTP controller URL")
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()
	if _, err := NewClient(Config{ControllerURL: server.URL, ProbeID: "p1", Token: "secret"}, detector.Checker{}); err != nil {
		t.Fatal(err)
	}
	if _, err := NewClient(Config{ControllerURL: server.URL, ProbeID: "p1", Token: "secret", TLSConfig: &tls.Config{InsecureSkipVerify: true}}, detector.Checker{}); err == nil {
		t.Fatal("insecure TLS must be rejected")
	}
}

func TestHandlerBearerAndQueue(t *testing.T) {
	q := &fakeQueue{}
	h := Handler{Queue: q, Auth: auth("abc")}
	r := httptest.NewRequest("GET", "/api/v1/probes/p1/jobs", nil)
	r.Header.Set("Authorization", "Bearer bad")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 401 {
		t.Fatalf("got %d", w.Code)
	}
	r = httptest.NewRequest("GET", "/api/v1/probes/p1/jobs", nil)
	r.Header.Set("Authorization", "Bearer abc")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"job":null`) {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
}

type auth string

func (a auth) Authorize(v string) (string, bool) { return "p1", v == string(a) }

type fakeQueue struct{}

func (*fakeQueue) Claim(context.Context, string) (Job, bool, error) { return Job{}, false, nil }
func (*fakeQueue) Submit(context.Context, string, Result) error     { return nil }
