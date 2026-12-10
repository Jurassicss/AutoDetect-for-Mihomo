package dns

import (
	"encoding/base64"
	mdns "github.com/miekg/dns"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestDoHAuthenticationAndValidation(t *testing.T) {
	s := New(nil, "secret", nil)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, httptest.NewRequest("GET", "/dns-query?dns=AA", nil))
	if w.Code != 401 {
		t.Fatal(w.Code)
	}
	w = httptest.NewRecorder()
	s.ServeHTTP(w, httptest.NewRequest("GET", "/dns-query?token=secret&dns=bad", nil))
	if w.Code != 400 {
		t.Fatal(w.Code)
	}
	w = httptest.NewRecorder()
	s.ServeHTTP(w, httptest.NewRequest("GET", "/dns-query/secret?dns=bad", nil))
	if w.Code != 400 {
		t.Fatalf("path token rejected: %d", w.Code)
	}
	w = httptest.NewRecorder()
	s.ServeHTTP(w, httptest.NewRequest("GET", "/dns-query/wrong?dns=bad", nil))
	if w.Code != 401 {
		t.Fatalf("wrong path token accepted: %d", w.Code)
	}
	w = httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/dns-query?token=secret", strings.NewReader("x"))
	r.Header.Set("Content-Type", "text/plain")
	s.ServeHTTP(w, r)
	if w.Code != 415 {
		t.Fatal(w.Code)
	}
	if got := s.Stats(); got.DNSRequests != 0 || got.LastDNSRequest != nil {
		t.Fatalf("invalid requests changed DNS stats: %+v", got)
	}
}

func TestStatsCountOnlyAuthenticatedValidQuestions(t *testing.T) {
	s := New(nil, "secret", nil)
	if got := s.Stats(); got.DNSRequests != 0 || got.LastDNSRequest != nil || got.DNSObservationDrops != 0 {
		t.Fatalf("unexpected initial stats: %+v", got)
	}

	query := validQuery(t)
	unauthorized := httptest.NewRequest("POST", "/dns-query?token=wrong", strings.NewReader(string(query)))
	unauthorized.Header.Set("Content-Type", "application/dns-message")
	unauthorizedResponse := httptest.NewRecorder()
	s.ServeHTTP(unauthorizedResponse, unauthorized)
	if unauthorizedResponse.Code != http.StatusUnauthorized {
		t.Fatalf("unauthorized request got %d", unauthorizedResponse.Code)
	}

	before := time.Now().UTC()
	if got := postQuery(s, query).Code; got != http.StatusBadGateway {
		t.Fatalf("valid request without upstream got %d", got)
	}
	after := time.Now().UTC()
	got := s.Stats()
	if got.DNSRequests != 1 {
		t.Fatalf("dns_requests = %d, want 1", got.DNSRequests)
	}
	if got.LastDNSRequest == nil || got.LastDNSRequest.Before(before) || got.LastDNSRequest.After(after) || got.LastDNSRequest.Location() != time.UTC {
		t.Fatalf("last_dns_request = %v, want UTC time in request interval", got.LastDNSRequest)
	}
}

func validQuery(t *testing.T) []byte {
	t.Helper()
	q := new(mdns.Msg)
	q.SetQuestion("limit.example.", mdns.TypeA)
	b, e := q.Pack()
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func postQuery(s *Server, b []byte) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "/dns-query?token=secret", strings.NewReader(string(b)))
	r.Header.Set("Content-Type", "application/dns-message")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

func TestDoHRateLimitReturns429(t *testing.T) {
	s := New(nil, "secret", nil)
	s.RateBurst = 1
	s.RatePerSecond = 0.001
	b := validQuery(t)
	if got := postQuery(s, b).Code; got != 502 {
		t.Fatalf("first request should reach upstream, got %d", got)
	}
	if got := postQuery(s, b).Code; got != 429 {
		t.Fatalf("second request should be rate limited, got %d", got)
	}
}

func TestDoHInFlightLimitReturns503(t *testing.T) {
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	upstream := &mdns.Server{Addr: "127.0.0.1:0", Net: "udp", Handler: mdns.HandlerFunc(func(w mdns.ResponseWriter, q *mdns.Msg) {
		entered <- struct{}{}
		<-release
		m := new(mdns.Msg)
		m.SetReply(q)
		_ = w.WriteMsg(m)
	})}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	upstream.PacketConn = pc
	go upstream.ActivateAndServe()
	defer upstream.Shutdown()
	s := New([]string{pc.LocalAddr().String()}, "secret", nil)
	s.MaxInFlight = 1
	s.RateBurst = 10
	b := validQuery(t)
	var wg sync.WaitGroup
	first := make(chan int, 1)
	wg.Add(1)
	go func() { defer wg.Done(); first <- postQuery(s, b).Code }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("first query never reached upstream")
	}
	if got := postQuery(s, b).Code; got != 503 {
		t.Fatalf("second concurrent request got %d", got)
	}
	close(release)
	wg.Wait()
	if got := <-first; got != 200 {
		t.Fatalf("first response got %d", got)
	}
}
func TestDoHGetAndPost(t *testing.T) {
	upstream := &mdns.Server{Addr: "127.0.0.1:0", Net: "udp", Handler: mdns.HandlerFunc(func(w mdns.ResponseWriter, q *mdns.Msg) {
		m := new(mdns.Msg)
		m.SetReply(q)
		m.Answer = []mdns.RR{&mdns.A{Hdr: mdns.RR_Header{Name: q.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60}}}
		m.Answer[0].(*mdns.A).A = []byte{8, 8, 8, 8}
		_ = w.WriteMsg(m)
	})}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	upstream.PacketConn = pc
	go upstream.ActivateAndServe()
	defer upstream.Shutdown()
	s := New([]string{pc.LocalAddr().String()}, "secret", nil)
	q := new(mdns.Msg)
	q.SetQuestion("example.com.", mdns.TypeA)
	wire, _ := q.Pack()
	for _, method := range []string{"GET", "POST"} {
		url := "/dns-query?token=secret"
		var body *strings.Reader
		if method == "GET" {
			url += "&dns=" + base64.RawURLEncoding.EncodeToString(wire)
			body = strings.NewReader("")
		} else {
			body = strings.NewReader(string(wire))
		}
		r := httptest.NewRequest(method, url, body)
		if method == "POST" {
			r.Header.Set("Content-Type", "application/dns-message")
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatalf("%s: %d %s", method, w.Code, w.Body.String())
		}
		m := new(mdns.Msg)
		if m.Unpack(w.Body.Bytes()) != nil || len(m.Answer) != 1 {
			t.Fatal("bad DNS response")
		}
	}
}

func TestConcurrentDoHMethodsDoNotWaitForObservationWriter(t *testing.T) {
	upstream := &mdns.Server{Addr: "127.0.0.1:0", Net: "udp", Handler: mdns.HandlerFunc(func(w mdns.ResponseWriter, q *mdns.Msg) {
		m := new(mdns.Msg)
		m.SetReply(q)
		m.Answer = []mdns.RR{&mdns.A{Hdr: mdns.RR_Header{Name: q.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60}, A: net.IPv4(8, 8, 8, 8)}}
		_ = w.WriteMsg(m)
	})}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	upstream.PacketConn = pc
	go upstream.ActivateAndServe()
	defer upstream.Shutdown()

	callbackStarted := make(chan struct{})
	releaseCallback := make(chan struct{})
	callbackDone := make(chan struct{})
	var callbackOnce sync.Once
	var callbackDoneOnce sync.Once
	s := New([]string{pc.LocalAddr().String()}, "secret", func(Observation) {
		callbackOnce.Do(func() { close(callbackStarted) })
		<-releaseCallback
		callbackDoneOnce.Do(func() { close(callbackDone) })
	})
	s.RateBurst = 64
	s.MaxInFlight = 64
	q := new(mdns.Msg)
	q.SetQuestion("parallel.example.", mdns.TypeA)
	wire, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}

	const requests = 32
	results := make(chan int, requests)
	var wg sync.WaitGroup
	for i := 0; i < requests; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			method := "GET"
			url := "/dns-query/secret?dns=" + base64.RawURLEncoding.EncodeToString(wire)
			body := strings.NewReader("")
			if i%2 == 1 {
				method = "POST"
				body = strings.NewReader(string(wire))
			}
			r := httptest.NewRequest(method, url, body)
			if method == "POST" {
				r.Header.Set("Content-Type", "application/dns-message")
			}
			w := httptest.NewRecorder()
			s.ServeHTTP(w, r)
			results <- w.Code
		}(i)
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-callbackStarted:
	case <-time.After(time.Second):
		t.Fatal("observation callback never started")
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		close(releaseCallback)
		t.Fatal("DNS responses waited for the blocked observation callback")
	}
	close(releaseCallback)
	select {
	case <-callbackDone:
	case <-time.After(time.Second):
		t.Fatal("observation callback did not finish")
	}
	close(results)
	for code := range results {
		if code != http.StatusOK {
			t.Errorf("concurrent DoH request got HTTP %d", code)
		}
	}
}
