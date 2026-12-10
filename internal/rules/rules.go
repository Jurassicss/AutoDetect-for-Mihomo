// Package rules builds and serves Mihomo rule-provider snapshots.
package rules

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

type Snapshot struct {
	Version       string
	Checksum      string
	Created       time.Time
	Domains       []byte
	IPs           []byte
	DirectDomains []byte `json:",omitempty"`
}
type payload struct {
	Payload []string `yaml:"payload"`
}

// Build creates deterministic YAML provider documents. IPs must be explicitly classified as blocked.
func Build(domains, ips []string, version string) (*Snapshot, error) {
	return BuildWithDirect(domains, ips, nil, version)
}
func BuildWithDirect(domains, ips, direct []string, version string) (*Snapshot, error) {
	ds := unique(domains)
	is := make([]string, 0, len(ips))
	for _, raw := range ips {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if strings.Contains(raw, "/") {
			_, n, err := net.ParseCIDR(raw)
			if err != nil {
				return nil, fmt.Errorf("invalid CIDR %q: %w", raw, err)
			}
			is = append(is, n.String())
		} else {
			ip := net.ParseIP(raw)
			if ip == nil {
				return nil, fmt.Errorf("invalid IP %q", raw)
			}
			bits := 128
			if ip.To4() != nil {
				ip = ip.To4()
				bits = 32
			}
			is = append(is, fmt.Sprintf("%s/%d", ip, bits))
		}
	}
	is = unique(is)
	db, err := yaml.Marshal(payload{ds})
	if err != nil {
		return nil, err
	}
	ib, err := yaml.Marshal(payload{is})
	if err != nil {
		return nil, err
	}
	dbDirect, err := yaml.Marshal(payload{unique(direct)})
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	h.Write(db)
	h.Write(ib)
	h.Write(dbDirect)
	sum := hex.EncodeToString(h.Sum(nil))
	if version == "" {
		version = sum[:16]
	}
	return &Snapshot{Version: version, Checksum: sum, Created: time.Now().UTC(), Domains: db, IPs: ib, DirectDomains: dbDirect}, nil
}
func unique(in []string) []string {
	m := map[string]bool{}
	for _, s := range in {
		s = strings.TrimSpace(strings.TrimSuffix(s, "."))
		if s != "" {
			m[strings.ToLower(s)] = true
		}
	}
	out := make([]string, 0, len(m))
	for s := range m {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

type Store struct {
	mu      sync.RWMutex
	current *Snapshot
	dir     string
}

func NewStore(dir string) *Store { return &Store{dir: dir} }

// Load restores one verified snapshot after a restart.
func (s *Store) Load() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dir == "" {
		return os.ErrNotExist
	}
	b, e := os.ReadFile(filepath.Join(s.dir, "snapshot.json"))
	if e != nil {
		return e
	}
	var v Snapshot
	if e = json.Unmarshal(b, &v); e != nil {
		return e
	}
	h := sha256.New()
	h.Write(v.Domains)
	h.Write(v.IPs)
	if len(v.DirectDomains) > 0 {
		h.Write(v.DirectDomains)
	}
	sum := hex.EncodeToString(h.Sum(nil))
	if sum != v.Checksum {
		return fmt.Errorf("snapshot checksum mismatch")
	}
	s.current = &v
	return nil
}
func (s *Store) Current() *Snapshot { s.mu.RLock(); defer s.mu.RUnlock(); return s.current }

// Publish persists both files through temp+rename before atomically making the snapshot visible.
func (s *Store) Publish(v *Snapshot) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if v == nil {
		return fmt.Errorf("nil snapshot")
	}
	if s.dir != "" {
		if err := os.MkdirAll(s.dir, 0755); err != nil {
			return err
		}
		if err := atomicWrite(filepath.Join(s.dir, "proxy-domains.yaml"), v.Domains); err != nil {
			return err
		}
		if err := atomicWrite(filepath.Join(s.dir, "proxy-ips.yaml"), v.IPs); err != nil {
			return err
		}
		if len(v.DirectDomains) > 0 {
			if err := atomicWrite(filepath.Join(s.dir, "direct-domains.yaml"), v.DirectDomains); err != nil {
				return err
			}
		}
		b, err := json.Marshal(v)
		if err != nil {
			return err
		}
		if err = atomicWrite(filepath.Join(s.dir, "snapshot.json"), b); err != nil {
			return err
		}
	}
	s.current = v
	return nil
}
func atomicWrite(path string, b []byte) error {
	f, e := os.CreateTemp(filepath.Dir(path), ".rules-*")
	if e != nil {
		return e
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, e = f.Write(b); e != nil {
		f.Close()
		return e
	}
	if e = f.Sync(); e != nil {
		f.Close()
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	return os.Rename(tmp, path)
}

func (s *Store) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/rules/version" {
		v := s.Current()
		if v == nil {
			http.Error(w, "rules unavailable", 503)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprintln(w, v.Version)
		return
	}
	v := s.Current()
	if v == nil {
		http.Error(w, "rules unavailable", 503)
		return
	}
	var b []byte
	switch r.URL.Path {
	case "/rules/proxy-domains.yaml":
		b = v.Domains
	case "/rules/proxy-ips.yaml":
		b = v.IPs
	case "/rules/direct-domains.yaml":
		b = v.DirectDomains
		if len(b) == 0 {
			b = []byte("payload: []\n")
		}
	default:
		http.NotFound(w, r)
		return
	}
	etag := `"` + v.Checksum + `"`
	w.Header().Set("ETag", etag)
	w.Header().Set("Last-Modified", v.Created.UTC().Format(http.TimeFormat))
	w.Header().Set("Content-Type", "application/yaml")
	if r.Header.Get("If-None-Match") == etag || r.Header.Get("If-Modified-Since") == v.Created.UTC().Format(http.TimeFormat) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Write(b)
}
