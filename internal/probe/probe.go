// Package probe implements the authenticated, outbound-only Probe client and
// the Controller's small job-poll/result-receive HTTP surface.
package probe

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"autodetect/internal/detector"
)

const maxMessage = 1 << 20

type Metadata struct {
	Name    string `json:"name"`
	Country string `json:"country"`
	Network string `json:"network"`
}
type Job struct {
	ID            string `json:"id"`
	Domain        string `json:"domain"`
	TargetProbeID string `json:"-"`
}
type Result struct {
	JobID     string          `json:"job_id"`
	ProbeID   string          `json:"probe_id"`
	Metadata  Metadata        `json:"metadata"`
	CheckedAt time.Time       `json:"checked_at"`
	Check     detector.Result `json:"check"`
}
type Config struct {
	ControllerURL string
	ProbeID       string
	Token         string
	Metadata      Metadata
	PollInterval  time.Duration
	Timeout       time.Duration
	Concurrency   int
	TLSConfig     *tls.Config
}

type Client struct {
	cfg     Config
	http    *http.Client
	checker detector.Checker
}

func NewClient(cfg Config, checker detector.Checker) (*Client, error) {
	u, err := url.Parse(cfg.ControllerURL)
	if err != nil || u.Host == "" || u.Scheme != "https" {
		return nil, errors.New("controller URL must be an absolute HTTPS URL")
	}
	if cfg.Token == "" || cfg.ProbeID == "" {
		return nil, errors.New("probe ID and bearer token are required")
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 10 * time.Second
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 15 * time.Second
	}
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = 2
	}
	if cfg.Concurrency > 32 {
		return nil, errors.New("concurrency exceeds hard limit 32")
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.TLSConfig != nil {
		tlsCfg = cfg.TLSConfig.Clone()
		if tlsCfg.InsecureSkipVerify {
			return nil, errors.New("TLS certificate verification cannot be disabled")
		}
	}
	return &Client{cfg: cfg, http: &http.Client{Timeout: cfg.Timeout, Transport: &http.Transport{TLSClientConfig: tlsCfg}}, checker: checker}, nil
}

// Run polls over an outbound connection; it stops promptly when ctx is cancelled.
func (c *Client) Run(ctx context.Context) error {
	sem := make(chan struct{}, c.cfg.Concurrency)
	var wg sync.WaitGroup
	defer wg.Wait()
	ticker := time.NewTicker(c.cfg.PollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			select {
			case sem <- struct{}{}:
			default:
				continue
			}
			job, ok, err := c.poll(ctx)
			if err != nil || !ok {
				<-sem
				continue
			}
			wg.Add(1)
			go func(j Job) { defer wg.Done(); defer func() { <-sem }(); c.execute(ctx, j) }(job)
		}
	}
}

func (c *Client) poll(ctx context.Context) (Job, bool, error) {
	path := fmt.Sprintf("/api/v1/probes/%s/jobs", url.PathEscape(c.cfg.ProbeID))
	var envelope struct {
		Job *Job `json:"job"`
	}
	err := c.request(ctx, http.MethodGet, path, nil, &envelope)
	if err != nil {
		return Job{}, false, err
	}
	if envelope.Job == nil {
		return Job{}, false, nil
	}
	if envelope.Job.ID == "" || envelope.Job.Domain == "" {
		return Job{}, false, errors.New("controller returned malformed job")
	}
	return *envelope.Job, true, nil
}
func (c *Client) execute(ctx context.Context, j Job) {
	check := c.checker.Check(ctx, j.Domain)
	result := Result{JobID: j.ID, ProbeID: c.cfg.ProbeID, Metadata: c.cfg.Metadata, CheckedAt: time.Now().UTC(), Check: check}
	_ = c.request(ctx, http.MethodPost, fmt.Sprintf("/api/v1/probes/%s/results", url.PathEscape(c.cfg.ProbeID)), result, nil)
}
func (c *Client) request(ctx context.Context, method, path string, body any, out any) error {
	base, _ := url.Parse(c.cfg.ControllerURL)
	base.Path = strings.TrimRight(base.Path, "/") + path
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, base.String(), reader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.cfg.Token)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxMessage+1))
	if err != nil {
		return err
	}
	if len(data) > maxMessage {
		return errors.New("controller response too large")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("controller returned HTTP %d", resp.StatusCode)
	}
	if out != nil && len(data) > 0 {
		return json.Unmarshal(data, out)
	}
	return nil
}

// Queue is the controller-side interface expected by Handler.
type Queue interface {
	Claim(ctx context.Context, probeID string) (Job, bool, error)
	Submit(ctx context.Context, probeID string, result Result) error
}
type ProbeAuthorizer interface {
	Authorize(token string) (probeID string, ok bool)
}
type Handler struct {
	Queue Queue
	Auth  ProbeAuthorizer
}

func (h Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h.Queue == nil || h.Auth == nil {
		http.Error(w, "probe API unavailable", 503)
		return
	}
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) != 5 || parts[0] != "api" || parts[1] != "v1" || parts[2] != "probes" {
		http.NotFound(w, r)
		return
	}
	probeID, ok := h.Auth.Authorize(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
	if !ok || probeID != parts[3] {
		http.Error(w, "unauthorized", 401)
		return
	}
	switch {
	case r.Method == http.MethodGet && parts[4] == "jobs":
		job, exists, err := h.Queue.Claim(r.Context(), probeID)
		if err != nil {
			http.Error(w, "queue unavailable", 503)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if !exists {
			_, _ = w.Write([]byte(`{"job":null}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]Job{"job": job})
	case r.Method == http.MethodPost && parts[4] == "results":
		var result Result
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxMessage))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&result); err != nil {
			http.Error(w, "invalid result", 400)
			return
		}
		if result.ProbeID != probeID || result.JobID == "" || result.Check.Domain == "" {
			http.Error(w, "invalid result", 400)
			return
		}
		if err := h.Queue.Submit(r.Context(), probeID, result); err != nil {
			http.Error(w, "result rejected", 409)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", 405)
	}
}
