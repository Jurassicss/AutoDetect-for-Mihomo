package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"autodetect/internal/filters"
	"autodetect/internal/storage"
)

type fakeBackend struct {
	listLimit, listOffset int
	search, filterStatus  string
	status, domain        string
}

type fakeFilterSettings struct {
	config         filters.Config
	err            error
	field          string
	before, values []string
}

func (f *fakeFilterSettings) GetFilters(context.Context) (filters.Config, error) {
	return f.config, nil
}
func (f *fakeFilterSettings) PutFilters(_ context.Context, c filters.Config) error {
	f.config = c
	return nil
}
func (f *fakeFilterSettings) PatchFilterField(_ context.Context, field string, before, values []string) (filters.Config, error) {
	f.field, f.before, f.values = field, before, values
	if f.err != nil {
		return filters.Config{}, f.err
	}
	current, err := filters.FieldValues(f.config, field)
	if err != nil {
		return filters.Config{}, err
	}
	if len(current) != len(before) {
		return filters.Config{}, filters.ErrConflict
	}
	for i := range current {
		if current[i] != before[i] {
			return filters.Config{}, filters.ErrConflict
		}
	}
	f.config, err = filters.WithField(f.config, field, values)
	return f.config, err
}

func TestPatchFilterFieldPreservesOtherFieldsAndNotifies(t *testing.T) {
	settings := &fakeFilterSettings{config: filters.Config{Exclude: filters.ExcludeConfig{Domains: []string{"preserve.example"}}}}
	var notified filters.Config
	h := (&API{FilterStore: settings, OnFiltersChanged: func(c filters.Config) error { notified = c; return nil }}).Handler()
	body := `{"field":"include.domains","before":[],"values":["proxy.example"]}`
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodPatch, "/api/v1/filters", strings.NewReader(body)))
	if w.Code != 200 || len(settings.config.Exclude.Domains) != 1 || settings.config.Exclude.Domains[0] != "preserve.example" || len(notified.Include.Domains) != 1 {
		t.Fatalf("status=%d config=%#v notified=%#v body=%s", w.Code, settings.config, notified, w.Body.String())
	}
}

func TestPatchFilterFieldConflictAndInvalid(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		err        error
		want       int
	}{
		{"conflict", `{"field":"exclude.domains","before":["old.example"],"values":["new.example"]}`, filters.ErrConflict, 409},
		{"invalid field", `{"field":"exclude.unknown","before":[],"values":[]}`, nil, 400},
		{"invalid values", `{"field":"include.cidr","before":[],"values":["bad"]}`, filters.ErrInvalid, 400},
		{"trailing json", `{"field":"include.domains","before":[],"values":[]} {}`, nil, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			settings := &fakeFilterSettings{config: filters.Config{}, err: tc.err}
			h := (&API{FilterStore: settings}).Handler()
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest(http.MethodPatch, "/api/v1/filters", strings.NewReader(tc.body)))
			if w.Code != tc.want {
				t.Fatalf("got status %d, want %d: %s", w.Code, tc.want, w.Body.String())
			}
		})
	}
}

func TestPatchFilterFieldRequiresAtomicBackend(t *testing.T) {
	h := (&API{FilterStore: onlyLegacyFilters{}}).Handler()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodPatch, "/api/v1/filters", strings.NewReader(`{"field":"exclude.domains","before":[],"values":[]}`)))
	if w.Code != 503 {
		t.Fatalf("got status %d", w.Code)
	}
}

type onlyLegacyFilters struct{}

func (onlyLegacyFilters) GetFilters(context.Context) (filters.Config, error) {
	return filters.Config{}, nil
}
func (onlyLegacyFilters) PutFilters(context.Context, filters.Config) error {
	return errors.New("unused")
}

func (f *fakeBackend) Stats(context.Context) (storage.Stats, error) {
	return storage.Stats{Domains: 7}, nil
}
func (f *fakeBackend) SearchDomains(_ context.Context, search, status string, l, o int) ([]storage.Domain, int64, error) {
	f.listLimit, f.listOffset = l, o
	f.search, f.filterStatus = search, status
	return []storage.Domain{{ID: 1, Name: "api.example", Status: "blocked"}}, 1234, nil
}
func (f *fakeBackend) SetStatus(_ context.Context, d, s string, _ float64) error {
	f.domain, f.status = d, s
	return nil
}
func (f *fakeBackend) GetDomain(_ context.Context, n string) (storage.Domain, error) {
	return storage.Domain{ID: 1, Name: n, Status: "pending", FirstSeen: time.Now()}, nil
}

func TestPagination(t *testing.T) {
	b := &fakeBackend{}
	h := (&API{Store: b}).Handler()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/domains?limit=25&offset=50", nil))
	if w.Code != 200 || b.listLimit != 25 || b.listOffset != 50 {
		t.Fatalf("status=%d limit=%d offset=%d", w.Code, b.listLimit, b.listOffset)
	}
	if !strings.Contains(w.Body.String(), `"total":1234`) || !strings.Contains(w.Body.String(), `"api.example"`) {
		t.Fatalf("response did not preserve database page and total: %s", w.Body.String())
	}
}

func TestDomainSearchUsesBackendFilters(t *testing.T) {
	b := &fakeBackend{}
	h := (&API{Store: b}).Handler()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/domains?search=%20Example.COM%20&status=blocked&limit=2&offset=8", nil))
	if w.Code != 200 || b.search != "Example.COM" || b.filterStatus != "blocked" || b.listLimit != 2 || b.listOffset != 8 {
		t.Fatalf("status=%d search=%q statusFilter=%q limit=%d offset=%d", w.Code, b.search, b.filterStatus, b.listLimit, b.listOffset)
	}
}
func TestNilStoreDoesNotPanic(t *testing.T) {
	h := (&API{}).Handler()
	for _, tc := range []struct{ method, path, body string }{{"GET", "/api/v1/domains/example.com", ""}, {"PATCH", "/api/v1/domains/example.com", `{"status":"manual_direct"}`}} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body)))
		if w.Code != 503 {
			t.Fatalf("%s got %d", tc.method, w.Code)
		}
	}
}
func TestManualOverridePatch(t *testing.T) {
	b := &fakeBackend{}
	h := (&API{Store: b}).Handler()
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPatch, "/api/v1/domains/Example.com.", strings.NewReader(`{"status":"manual_proxy"}`))
	r.Header.Set("Content-Type", "application/json")
	h.ServeHTTP(w, r)
	if w.Code != 200 || b.status != "manual_proxy" || b.domain != "example.com" {
		t.Fatalf("status=%d domain=%q override=%q", w.Code, b.domain, b.status)
	}
}
func TestCheckRejectsInvalidInput(t *testing.T) {
	h := (&API{}).Handler()
	for _, body := range []string{`{}`, `{"domain":""}`, `not-json`} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/v1/domains/check", strings.NewReader(body)))
		if w.Code != 400 {
			t.Fatalf("body %q got %d", body, w.Code)
		}
		var v map[string]string
		if json.Unmarshal(w.Body.Bytes(), &v) != nil || v["error"] == "" {
			t.Fatal("missing error response")
		}
	}
}
