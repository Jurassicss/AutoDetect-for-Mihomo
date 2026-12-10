package dns

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	mdns "github.com/miekg/dns"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Observation struct {
	Domain string
	IPs    []string
}

// Stats contains privacy-preserving counters for this DNS server instance.
type Stats struct {
	DNSRequests         uint64     `json:"dns_requests"`
	LastDNSRequest      *time.Time `json:"last_dns_request"`
	DNSObservationDrops uint64     `json:"dns_observation_drops"`
}

type entry struct {
	wire   []byte
	expiry time.Time
}
type Server struct {
	Upstreams        []string
	Token            string
	Observe          func(Observation)
	observations     chan Observation
	mu               sync.Mutex
	cache            map[string]entry
	client           mdns.Client
	RatePerSecond    float64
	RateBurst        int
	MaxInFlight      int
	limitMu          sync.Mutex
	tokens           float64
	lastTokenRefill  time.Time
	flightOnce       sync.Once
	inflight         chan struct{}
	dnsRequests      atomic.Uint64
	lastDNSRequest   atomic.Int64
	observationDrops atomic.Uint64
}

func New(upstreams []string, token string, observe func(Observation)) *Server {
	s := &Server{Upstreams: upstreams, Token: token, Observe: observe, cache: make(map[string]entry), client: mdns.Client{Net: "udp", Timeout: 3 * time.Second}, RatePerSecond: 100, RateBurst: 200, MaxInFlight: 64}
	if observe != nil {
		// A slow DB writer must not delay DNS replies. Keep this queue bounded;
		// if downstream storage falls behind, stale observations are discarded.
		s.observations = make(chan Observation, 4096)
		go func() {
			for observation := range s.observations {
				s.Observe(observation)
			}
		}()
	}
	return s
}
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	provided := r.URL.Query().Get("token")
	if strings.HasPrefix(r.URL.Path, "/dns-query/") {
		provided = strings.TrimPrefix(r.URL.Path, "/dns-query/")
	}
	if s.Token == "" || subtle.ConstantTimeCompare([]byte(provided), []byte(s.Token)) != 1 {
		http.Error(w, "unauthorized", 401)
		return
	}
	var wire []byte
	var err error
	switch r.Method {
	case "GET":
		wire, err = base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
	case "POST":
		if strings.Split(r.Header.Get("Content-Type"), ";")[0] != "application/dns-message" {
			http.Error(w, "unsupported media type", 415)
			return
		}
		wire, err = io.ReadAll(io.LimitReader(r.Body, 4097))
		if len(wire) > 4096 {
			err = errors.New("too large")
		}
	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", 405)
		return
	}
	if err != nil || len(wire) == 0 || len(wire) > 4096 {
		http.Error(w, "invalid DNS message", 400)
		return
	}
	q := new(mdns.Msg)
	if q.Unpack(wire) != nil || len(q.Question) != 1 {
		http.Error(w, "invalid DNS question", 400)
		return
	}
	s.dnsRequests.Add(1)
	s.lastDNSRequest.Store(time.Now().UTC().UnixNano())
	if !s.allowRequest() {
		http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
		return
	}
	s.flightOnce.Do(func() {
		limit := s.MaxInFlight
		if limit <= 0 {
			limit = 64
		}
		s.inflight = make(chan struct{}, limit)
	})
	select {
	case s.inflight <- struct{}{}:
		defer func() { <-s.inflight }()
	default:
		http.Error(w, "resolver busy", http.StatusServiceUnavailable)
		return
	}
	key := fmt.Sprintf("%x", sha256.Sum256(wire[2:]))
	s.mu.Lock()
	cached, ok := s.cache[key]
	s.mu.Unlock()
	var resp *mdns.Msg
	if ok && time.Now().Before(cached.expiry) {
		resp = new(mdns.Msg)
		if resp.Unpack(cached.wire) == nil {
			resp.Id = q.Id
			remaining := uint32(time.Until(cached.expiry).Seconds())
			for _, rr := range resp.Answer {
				rr.Header().Ttl = remaining
			}
			goto write
		}
	}
	for _, up := range s.Upstreams {
		resp, _, err = s.client.ExchangeContext(r.Context(), q, up)
		if err == nil && resp != nil && resp.Rcode != mdns.RcodeServerFailure {
			break
		}
	}
	if err != nil || resp == nil {
		http.Error(w, "upstream unavailable", 502)
		return
	}
	if resp.Rcode == mdns.RcodeSuccess && len(resp.Answer) > 0 {
		ttl := uint32(300)
		for _, rr := range resp.Answer {
			if rr.Header().Ttl < ttl {
				ttl = rr.Header().Ttl
			}
		}
		if ttl > 0 {
			packed, _ := resp.Pack()
			s.mu.Lock()
			if len(s.cache) >= 4096 {
				for k := range s.cache {
					delete(s.cache, k)
					break
				}
			}
			s.cache[key] = entry{packed, time.Now().Add(time.Duration(ttl) * time.Second)}
			s.mu.Unlock()
		}
	}
write:
	if s.observations != nil {
		o := Observation{Domain: strings.TrimSuffix(q.Question[0].Name, ".")}
		for _, rr := range resp.Answer {
			switch x := rr.(type) {
			case *mdns.A:
				o.IPs = append(o.IPs, x.A.String())
			case *mdns.AAAA:
				o.IPs = append(o.IPs, x.AAAA.String())
			}
		}
		select {
		case s.observations <- o:
		default:
			// Preserve DNS latency when the bounded observation queue is full.
			s.observationDrops.Add(1)
		}
	}
	packed, err := resp.Pack()
	if err != nil {
		http.Error(w, "response error", 502)
		return
	}
	w.Header().Set("Content-Type", "application/dns-message")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(packed)
}

// Stats returns request and observation-queue counters without exposing query details.
func (s *Server) Stats() Stats {
	stats := Stats{
		DNSRequests:         s.dnsRequests.Load(),
		DNSObservationDrops: s.observationDrops.Load(),
	}
	if last := s.lastDNSRequest.Load(); last != 0 {
		at := time.Unix(0, last).UTC()
		stats.LastDNSRequest = &at
	}
	return stats
}

// allowRequest applies a per-server token bucket without recording client IPs.
func (s *Server) allowRequest() bool {
	rate := s.RatePerSecond
	if rate <= 0 {
		rate = 100
	}
	burst := s.RateBurst
	if burst <= 0 {
		burst = 200
	}
	now := time.Now()
	s.limitMu.Lock()
	defer s.limitMu.Unlock()
	if s.lastTokenRefill.IsZero() {
		s.tokens = float64(burst)
		s.lastTokenRefill = now
	}
	elapsed := now.Sub(s.lastTokenRefill).Seconds()
	if elapsed > 0 {
		s.tokens += elapsed * rate
		if s.tokens > float64(burst) {
			s.tokens = float64(burst)
		}
		s.lastTokenRefill = now
	}
	if s.tokens < 1 {
		return false
	}
	s.tokens--
	return true
}
