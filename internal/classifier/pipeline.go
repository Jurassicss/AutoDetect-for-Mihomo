package classifier

import (
	"context"
	"errors"
	"sort"
	"strings"
	"sync"
	"time"
)

// Repository supplies current manual choice and persists automatic decisions.
// Implementations must not overwrite manual_override values.
type Repository interface {
	ManualOverride(context.Context, string) (string, error)
	SaveDecision(context.Context, string, Decision) error
}
type recentResultsRepository interface {
	RecentResults(context.Context, string, time.Time) ([]ProbeResult, error)
}

// Pipeline groups independent probe observations by exact domain and persists
// conservative decisions. It deliberately has no parent-domain/IP aggregation.
type Pipeline struct {
	Repo    Repository
	Policy  Policy
	mu      sync.Mutex
	results map[string][]ProbeResult
	loaded  map[string]bool
}

func NewPipeline(repo Repository, policy Policy) *Pipeline {
	return &Pipeline{Repo: repo, Policy: policy, results: map[string][]ProbeResult{}, loaded: map[string]bool{}}
}
func (p *Pipeline) Add(ctx context.Context, r ProbeResult, now time.Time) (Decision, error) {
	if p == nil || p.Repo == nil {
		return Decision{}, errors.New("classifier repository unavailable")
	}
	domain := normalizeDomain(r.Check.Domain)
	if domain == "" || r.ProbeID == "" || r.JobID == "" {
		return Decision{}, errors.New("probe ID, job ID and domain required")
	}
	r.Check.Domain = domain
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.loaded[domain] {
		if repo, ok := p.Repo.(recentResultsRepository); ok {
			age := p.Policy.MaxAge
			if age <= 0 {
				age = 24 * time.Hour
			}
			previous, loadErr := repo.RecentResults(ctx, domain, now.Add(-age))
			if loadErr != nil {
				return Decision{}, loadErr
			}
			p.results[domain] = append(p.results[domain], previous...)
		}
		p.loaded[domain] = true
	}
	list := p.results[domain]
	cutoff := now.Add(-p.Policy.MaxAge)
	fresh := list[:0]
	for _, old := range list {
		if p.Policy.MaxAge <= 0 || old.CheckedAt.After(cutoff) {
			fresh = append(fresh, old)
		}
	}
	// Retain one observation per job so retries cannot inflate confidence.
	updated := false
	for i := range fresh {
		if fresh[i].JobID == r.JobID {
			updated = true
			break
		}
	}
	if !updated {
		fresh = append(fresh, r)
	}
	if len(fresh) > 128 {
		sort.Slice(fresh, func(i, j int) bool { return fresh[i].CheckedAt.After(fresh[j].CheckedAt) })
		fresh = fresh[:128]
	}
	p.results[domain] = fresh
	if len(p.results) > 4096 {
		for oldDomain := range p.results {
			if oldDomain != domain {
				delete(p.results, oldDomain)
				delete(p.loaded, oldDomain)
				break
			}
		}
	}
	manual, err := p.Repo.ManualOverride(ctx, domain)
	if err != nil {
		return Decision{}, err
	}
	decision := Classify(fresh, manual, now, p.Policy)
	if manual != "" {
		return decision, nil
	}
	if err = p.Repo.SaveDecision(ctx, domain, decision); err != nil {
		return decision, err
	}
	return decision, nil
}
func normalizeDomain(s string) string {
	s = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
	if strings.ContainsAny(s, "/\\:@ \t\r\n") || s == "" {
		return ""
	}
	return s
}
