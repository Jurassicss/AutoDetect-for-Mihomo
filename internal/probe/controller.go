package probe

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"strings"
	"sync"
	"time"
)

var ErrQueueFull = errors.New("probe queue is full")

type queuedJob struct {
	job        Job
	created    time.Time
	expires    time.Time
	claimedBy  string
	leaseUntil time.Time
	result     *Result
	processing bool
}

// MemoryController provides a bounded, process-local implementation. Jobs and
// results are intentionally ephemeral; use a persistent Queue implementation
// for production restarts or multiple Controller instances.
type MemoryController struct {
	mu             sync.Mutex
	capacity       int
	ttl            time.Duration
	lease          time.Duration
	jobs           map[string]*queuedJob
	order          []string
	probeTokens    map[string][32]byte
	resultCallback func(context.Context, Result) error
}

// NewMemoryController hashes configured bearer tokens and associates each
// token with exactly one probe ID. tokens maps probe ID to its secret token.
func NewMemoryController(capacity int, ttl time.Duration, tokens map[string]string) (*MemoryController, error) {
	if capacity <= 0 {
		return nil, errors.New("capacity must be positive")
	}
	if capacity > 100000 {
		return nil, errors.New("capacity exceeds hard limit")
	}
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	m := &MemoryController{capacity: capacity, ttl: ttl, lease: 2 * time.Minute, jobs: map[string]*queuedJob{}, probeTokens: map[string][32]byte{}}
	for id, token := range tokens {
		if strings.TrimSpace(id) == "" || len(token) < 24 {
			return nil, errors.New("probe IDs and tokens of at least 24 characters are required")
		}
		m.probeTokens[id] = sha256.Sum256([]byte(token))
	}
	return m, nil
}

func (m *MemoryController) Authorize(token string) (string, bool) {
	if token == "" {
		return "", false
	}
	candidate := sha256.Sum256([]byte(token))
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, want := range m.probeTokens {
		if subtle.ConstantTimeCompare(candidate[:], want[:]) == 1 {
			return id, true
		}
	}
	return "", false
}

func (m *MemoryController) Enqueue(j Job) error {
	if strings.TrimSpace(j.ID) == "" || strings.TrimSpace(j.Domain) == "" || strings.ContainsAny(j.Domain, "/\\:@ \t\r\n") {
		return errors.New("job ID and valid domain are required")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	m.cleanup(now)
	if _, exists := m.jobs[j.ID]; exists {
		return errors.New("duplicate job ID")
	}
	if len(m.jobs) >= m.capacity {
		return ErrQueueFull
	}
	m.jobs[j.ID] = &queuedJob{job: Job{ID: j.ID, Domain: strings.TrimSuffix(strings.ToLower(j.Domain), "."), TargetProbeID: j.TargetProbeID}, created: now, expires: now.Add(m.ttl)}
	m.order = append(m.order, j.ID)
	return nil
}

func (m *MemoryController) Claim(ctx context.Context, probeID string) (Job, bool, error) {
	if err := ctx.Err(); err != nil {
		return Job{}, false, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	m.cleanup(now)
	if _, ok := m.probeTokens[probeID]; !ok {
		return Job{}, false, errors.New("unknown probe")
	}
	for _, id := range m.order {
		q := m.jobs[id]
		if q == nil || q.result != nil || q.processing || (q.job.TargetProbeID != "" && q.job.TargetProbeID != probeID) {
			continue
		}
		if q.claimedBy != "" && !now.After(q.leaseUntil) {
			continue
		}
		q.claimedBy = probeID
		q.leaseUntil = now.Add(m.lease)
		return q.job, true, nil
	}
	return Job{}, false, nil
}

func (m *MemoryController) Submit(ctx context.Context, probeID string, result Result) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	now := time.Now()
	m.cleanup(now)
	q := m.jobs[result.JobID]
	if q == nil || q.result != nil || q.claimedBy != probeID {
		m.mu.Unlock()
		return errors.New("job is expired, completed, or owned by another probe")
	}
	if result.ProbeID != probeID || strings.TrimSuffix(strings.ToLower(result.Check.Domain), ".") != q.job.Domain {
		m.mu.Unlock()
		return errors.New("result does not match claimed job")
	}
	copy := result
	copy.CheckedAt = copy.CheckedAt.UTC()
	if q.processing {
		m.mu.Unlock()
		return errors.New("result submission already in progress")
	}
	q.processing = true
	callback := m.resultCallback
	m.mu.Unlock()
	if callback != nil {
		if err := callback(ctx, copy); err != nil {
			m.mu.Lock()
			if m.jobs[result.JobID] == q {
				q.processing = false
			}
			m.mu.Unlock()
			return err
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.jobs[result.JobID] != q {
		return errors.New("job expired during result processing")
	}
	q.result = &copy
	q.processing = false
	return nil
}

// SetResultCallback installs an optional acceptance hook. It runs without the
// controller mutex held; returning an error rejects the result and leaves the
// claimed job retryable. Concurrent submissions for one job are serialized.
func (m *MemoryController) SetResultCallback(callback func(context.Context, Result) error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.resultCallback = callback
}

// TakeResult returns a completed result exactly once and frees its queue slot.
func (m *MemoryController) TakeResult(jobID string) (Result, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	q := m.jobs[jobID]
	if q == nil || q.result == nil {
		return Result{}, false
	}
	result := *q.result
	delete(m.jobs, jobID)
	m.compactOrder()
	return result, true
}

func (m *MemoryController) cleanup(now time.Time) {
	for id, q := range m.jobs {
		if now.After(q.expires) && !q.processing {
			delete(m.jobs, id)
			continue
		}
		if q.result == nil && q.claimedBy != "" && now.After(q.leaseUntil) {
			q.claimedBy = ""
		}
	}
	m.compactOrder()
}
func (m *MemoryController) compactOrder() {
	out := m.order[:0]
	for _, id := range m.order {
		if m.jobs[id] != nil {
			out = append(out, id)
		}
	}
	m.order = out
}
