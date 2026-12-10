// Package sshservers manages optional SSH controls independently of local checks.
package sshservers

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"

	"autodetect/internal/config"
	"autodetect/internal/foreignssh"
)

type Server struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	config.ForeignSSHConfig
}
type Document struct {
	Revision    int64    `json:"revision"`
	Items       []Server `json:"items"`
	MaxParallel int      `json:"max_parallel"`
}
type Check struct {
	OK         bool      `json:"ok"`
	HTTPStatus int       `json:"http_status"`
	Error      string    `json:"error,omitempty"`
	CheckedAt  time.Time `json:"checked_at"`
}
type View struct {
	Document
	Checks map[string]Check `json:"checks"`
}
type Save func(context.Context, int64, Document) error
type Probe func(context.Context, config.ForeignSSHConfig, string) (foreignssh.Result, error)

var ErrConflict = errors.New("SSH server settings changed; refresh and retry")
var validID = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)

type Manager struct {
	mu      sync.RWMutex
	doc     Document
	checks  map[string]Check
	save    Save
	probe   Probe
	active  int
	changed chan struct{}
	next    int
}

func Normalize(d Document) (Document, error) {
	if d.MaxParallel == 0 {
		d.MaxParallel = 4
	}
	if d.MaxParallel < 1 {
		return d, errors.New("SSH concurrency must be positive")
	}
	d.Items = append([]Server{}, d.Items...)
	seen := map[string]bool{}
	for i := range d.Items {
		s := &d.Items[i]
		if !validID.MatchString(s.ID) || seen[s.ID] {
			return d, errors.New("invalid or duplicate SSH server ID")
		}
		seen[s.ID] = true
		s.Name = strings.TrimSpace(s.Name)
		if s.Name == "" || len([]rune(s.Name)) > 80 || strings.IndexFunc(s.Name, unicode.IsControl) >= 0 {
			return d, errors.New("invalid SSH server name")
		}
		var err error
		s.ForeignSSHConfig, err = config.NormalizeForeignSSH(s.ForeignSSHConfig)
		if err != nil {
			return d, fmt.Errorf("server %s: %w", s.ID, err)
		}
	}
	return d, nil
}
func New(doc Document, save Save, probe Probe) (*Manager, error) {
	doc, err := Normalize(doc)
	if err != nil {
		return nil, err
	}
	if probe == nil {
		probe = func(ctx context.Context, c config.ForeignSSHConfig, domain string) (foreignssh.Result, error) {
			return (foreignssh.Client{Config: c}).Check(ctx, domain)
		}
	}
	return &Manager{doc: doc, save: save, probe: probe, checks: map[string]Check{}, changed: make(chan struct{})}, nil
}
func (m *Manager) Snapshot() View {
	m.mu.RLock()
	defer m.mu.RUnlock()
	d := m.doc
	d.Items = append([]Server{}, d.Items...)
	v := View{Document: d, Checks: map[string]Check{}}
	for k, c := range m.checks {
		v.Checks[k] = c
	}
	return v
}

// Activate recovers a read-only startup instance once PostgreSQL is available.
func (m *Manager) Activate(restored *Manager) {
	restored.mu.RLock()
	defer restored.mu.RUnlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.save != nil {
		return
	}
	m.doc = restored.doc
	m.doc.Items = append([]Server{}, restored.doc.Items...)
	m.save = restored.save
	m.signal()
}
func (m *Manager) Replace(ctx context.Context, d Document) error {
	d, err := Normalize(d)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if d.Revision != m.doc.Revision {
		return ErrConflict
	}
	d.Revision++
	if m.save == nil {
		return errors.New("SSH settings storage unavailable")
	}
	if err = m.save(ctx, m.doc.Revision, d); err != nil {
		return err
	}
	// Drop stale health when an endpoint is edited, disabled or deleted.
	for _, old := range m.doc.Items {
		found := false
		for _, s := range d.Items {
			if s == old {
				found = true
				break
			}
		}
		if !found {
			delete(m.checks, old.ID)
		}
	}
	m.doc = d
	m.signal()
	return nil
}

// signal is called with mu held to wake queued callers after capacity changes.
func (m *Manager) signal() { close(m.changed); m.changed = make(chan struct{}) }
func (m *Manager) acquire(ctx context.Context) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		m.mu.Lock()
		if m.active < m.doc.MaxParallel {
			m.active++
			m.mu.Unlock()
			return nil
		}
		changed := m.changed
		m.mu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-changed:
		}
	}
}
func (m *Manager) release() { m.mu.Lock(); m.active--; m.signal(); m.mu.Unlock() }
func (m *Manager) run(ctx context.Context, s Server, domain string) (foreignssh.Result, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Duration(s.TimeoutSeconds)*time.Second)
	defer cancel()
	if err := m.acquire(ctx); err != nil {
		return foreignssh.Result{}, err
	}
	defer m.release()
	cfg := s.ForeignSSHConfig
	cfg.Enabled = true
	r, err := m.probe(ctx, cfg, domain)
	if errors.Is(err, context.Canceled) {
		return r, err
	}
	c := Check{OK: err == nil && r.Available, HTTPStatus: r.HTTPStatus, CheckedAt: time.Now().UTC()}
	if err != nil {
		c.Error = "SSH/HTTPS недоступен: проверьте ключ, known_hosts, python3 и timeout"
	}
	m.mu.Lock()
	for _, current := range m.doc.Items {
		if current == s {
			m.checks[s.ID] = c
			break
		}
	}
	m.mu.Unlock()
	return r, err
}
func (m *Manager) Test(ctx context.Context, id, domain string) (Check, error) {
	for _, s := range m.Snapshot().Items {
		if s.ID == id {
			r, err := m.run(ctx, s, domain)
			c := Check{OK: err == nil && r.Available, HTTPStatus: r.HTTPStatus, CheckedAt: time.Now().UTC()}
			if err != nil {
				c.Error = "SSH/HTTPS недоступен: проверьте ключ, known_hosts, python3 и timeout"
			}
			return c, nil
		}
	}
	return Check{}, errors.New("SSH server not found")
}

// Check tests enabled hosts concurrently. Any success confirms foreign access;
// known denials veto only if no host succeeds. All SSH failures remain optional.
func (m *Manager) Check(ctx context.Context, domain string) (foreignssh.Result, error) {
	type result struct {
		value foreignssh.Result
		err   error
	}
	snapshot := m.Snapshot()
	items := make([]Server, 0, len(snapshot.Items))
	budget := 1
	for _, s := range snapshot.Items {
		if s.Enabled {
			items = append(items, s)
			budget = max(budget, s.TimeoutSeconds)
		}
	}
	if len(items) == 0 {
		return foreignssh.Result{}, errors.New("no SSH control available")
	}
	// An optional control has a bounded total deadline even for a long list.
	ctx, cancel := context.WithTimeout(ctx, time.Duration(budget)*time.Second)
	defer cancel()
	workers := min(len(items), snapshot.MaxParallel)
	m.mu.Lock()
	start := m.next % len(items)
	m.next = (start + workers) % len(items)
	m.mu.Unlock()
	ch := make(chan result, workers)
	jobs := make(chan Server)
	go func() {
		defer close(jobs)
		for i := range items {
			s := items[(start+i)%len(items)]
			select {
			case jobs <- s:
			case <-ctx.Done():
				return
			}
		}
	}()
	for i := 0; i < workers; i++ {
		go func() {
			for s := range jobs {
				r, e := m.run(ctx, s, domain)
				select {
				case ch <- result{r, e}:
				case <-ctx.Done():
					return
				}
			}
		}()
	}
	var known *foreignssh.Result
	var unknown foreignssh.Result
	for i := 0; i < len(items); i++ {
		select {
		case <-ctx.Done():
			return foreignssh.Result{}, ctx.Err()
		case r := <-ch:
			if r.err == nil {
				if r.value.Available {
					return r.value, nil
				}
				v := r.value
				known = &v
			} else {
				unknown = r.value
			}
		}
	}
	// A deadline can race with the last result delivery. A partial scan
	// must stay unknown even when the result channel wins that select.
	if err := ctx.Err(); err != nil {
		return foreignssh.Result{}, err
	}
	if known != nil {
		return *known, nil
	}
	return unknown, errors.New("no SSH control available")
}
