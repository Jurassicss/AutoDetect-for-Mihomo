package rules

import (
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestBuildAndServe(t *testing.T) {
	s, err := Build([]string{"Example.com", "example.com."}, []string{"192.0.2.1", "2001:db8::1"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(s.Domains), "example.com") != 1 || !strings.Contains(string(s.IPs), "192.0.2.1/32") || !strings.Contains(string(s.IPs), "2001:db8::1/128") {
		t.Fatalf("unexpected payloads: %s %s", s.Domains, s.IPs)
	}
	st := NewStore("")
	if err = st.Publish(s); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	st.ServeHTTP(w, httptest.NewRequest("GET", "/rules/proxy-domains.yaml", nil))
	if w.Code != 200 || w.Header().Get("ETag") == "" {
		t.Fatalf("response: %d %#v", w.Code, w.Header())
	}
	r := httptest.NewRequest("GET", "/rules/proxy-domains.yaml", nil)
	r.Header.Set("If-None-Match", w.Header().Get("ETag"))
	w2 := httptest.NewRecorder()
	st.ServeHTTP(w2, r)
	if w2.Code != 304 {
		t.Fatalf("expected 304 got %d", w2.Code)
	}
}
func TestPublishWritesSnapshots(t *testing.T) {
	dir := t.TempDir()
	s, e := Build(nil, nil, "v1")
	if e != nil {
		t.Fatal(e)
	}
	st := NewStore(dir)
	if e = st.Publish(s); e != nil {
		t.Fatal(e)
	}
	b, e := os.ReadFile(filepath.Join(dir, "proxy-domains.yaml"))
	if e != nil || string(b) != "payload: []\n" {
		t.Fatalf("%q %v", b, e)
	}
}
func TestRejectInvalidIP(t *testing.T) {
	if _, e := Build(nil, []string{"example.com"}, ""); e == nil {
		t.Fatal("expected validation error")
	}
}
func TestDirectRulesPersistAndServe(t *testing.T) {
	dir := t.TempDir()
	s, err := BuildWithDirect([]string{"proxy.example"}, nil, []string{"direct.example"}, "")
	if err != nil {
		t.Fatal(err)
	}
	store := NewStore(dir)
	if err := store.Publish(s); err != nil {
		t.Fatal(err)
	}
	reloaded := NewStore(dir)
	if err := reloaded.Load(); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	reloaded.ServeHTTP(w, httptest.NewRequest("GET", "/rules/direct-domains.yaml", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), "direct.example") {
		t.Fatalf("direct provider: %d %q", w.Code, w.Body.String())
	}
}

func TestConcurrentPublishRestoresLastSnapshot(t *testing.T) {
	store := NewStore(t.TempDir())
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			snapshot, err := BuildWithDirect([]string{fmt.Sprintf("proxy-%d.example", i)}, nil, []string{fmt.Sprintf("direct-%d.example", i)}, "")
			if err != nil {
				t.Error(err)
				return
			}
			if err := store.Publish(snapshot); err != nil {
				t.Error(err)
			}
		}(i)
	}
	wg.Wait()
	reloaded := NewStore(store.dir)
	if err := reloaded.Load(); err != nil {
		t.Fatal(err)
	}
	if reloaded.Current().Checksum != store.Current().Checksum {
		t.Fatal("persisted snapshot does not match latest publish")
	}
}
