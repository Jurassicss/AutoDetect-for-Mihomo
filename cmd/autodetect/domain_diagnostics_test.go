package main

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"autodetect/internal/rules"
)

func TestDomainDiagnosticsValidatesDomain(t *testing.T) {
	mux := http.NewServeMux()
	registerDomainDiagnostics(mux, nil, nil)
	for _, tc := range []struct {
		path string
		want int
	}{
		{path: "/api/v1/domain-diagnostics/Пример.РФ.", want: 503}, // Normalized before the unavailable DB is checked.
		{path: "/api/v1/domain-diagnostics/localhost", want: 400},
		{path: "/api/v1/domain-diagnostics/192.0.2.1", want: 400},
	} {
		recorder := httptest.NewRecorder()
		mux.ServeHTTP(recorder, httptest.NewRequest("GET", tc.path, nil))
		if recorder.Code != tc.want {
			t.Errorf("GET %s: got %d, want %d (%s)", tc.path, recorder.Code, tc.want, recorder.Body.String())
		}
	}
}

func TestPublishedProxyRuleUsesExactPayloadMembership(t *testing.T) {
	snapshot, err := rules.Build([]string{"rutracker.org", "www.youtube.com"}, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	store := rules.NewStore("")
	if err := store.Publish(snapshot); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		domain string
		want   bool
	}{
		{domain: "rutracker.org", want: true},
		{domain: "RUTRACKER.ORG", want: true},
		{domain: "www.rutracker.org", want: false},
		{domain: "youtube.com", want: false},
		{domain: "www.youtube.com", want: true},
	} {
		if got := publishedProxyRule(store, tc.domain); got != tc.want {
			t.Errorf("publishedProxyRule(%q) = %t, want %t", tc.domain, got, tc.want)
		}
	}
}

func TestPublishedProxyRuleHandlesUnavailableOrMalformedSnapshot(t *testing.T) {
	if publishedProxyRule(nil, "rutracker.org") {
		t.Fatal("nil store must not report a published rule")
	}
	store := rules.NewStore("")
	if publishedProxyRule(store, "rutracker.org") {
		t.Fatal("empty store must not report a published rule")
	}
	if err := store.Publish(&rules.Snapshot{Domains: []byte("not: [valid: yaml")}); err != nil {
		t.Fatal(err)
	}
	if publishedProxyRule(store, "rutracker.org") {
		t.Fatal("malformed rules payload must not report a published rule")
	}
}
