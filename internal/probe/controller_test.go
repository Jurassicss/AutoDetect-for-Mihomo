package probe

import (
	"context"
	"errors"
	"testing"
	"time"

	"autodetect/internal/detector"
)

func TestMemoryControllerClaimsAndCollects(t *testing.T) {
	m, err := NewMemoryController(2, time.Minute, map[string]string{"p1": "0123456789abcdef01234567", "p2": "abcdef0123456789abcdef01"})
	if err != nil {
		t.Fatal(err)
	}
	if id, ok := m.Authorize("0123456789abcdef01234567"); !ok || id != "p1" {
		t.Fatal("configured token did not authenticate")
	}
	if _, ok := m.Authorize("wrong"); ok {
		t.Fatal("accepted invalid token")
	}
	if err = m.Enqueue(Job{ID: "j1", Domain: "Example.COM."}); err != nil {
		t.Fatal(err)
	}
	j, ok, err := m.Claim(context.Background(), "p1")
	if err != nil || !ok || j.Domain != "example.com" {
		t.Fatalf("claim: %#v %v %v", j, ok, err)
	}
	if _, ok, err = m.Claim(context.Background(), "p2"); err != nil || ok {
		t.Fatalf("second probe acquired active lease: %v %v", ok, err)
	}
	bad := Result{JobID: "j1", ProbeID: "p2", Check: detector.Result{Domain: "example.com"}}
	if err = m.Submit(context.Background(), "p2", bad); err == nil {
		t.Fatal("accepted another probe's result")
	}
	good := Result{JobID: "j1", ProbeID: "p1", Check: detector.Result{Domain: "example.com"}, CheckedAt: time.Now()}
	if err = m.Submit(context.Background(), "p1", good); err != nil {
		t.Fatal(err)
	}
	got, ok := m.TakeResult("j1")
	if !ok || got.ProbeID != "p1" {
		t.Fatalf("result: %#v %v", got, ok)
	}
	if _, ok = m.TakeResult("j1"); ok {
		t.Fatal("result was returned twice")
	}
}
func TestMemoryControllerBoundsAndRejectsDuplicate(t *testing.T) {
	m, err := NewMemoryController(1, time.Minute, map[string]string{"p1": "0123456789abcdef01234567"})
	if err != nil {
		t.Fatal(err)
	}
	if err = m.Enqueue(Job{ID: "j1", Domain: "a.example"}); err != nil {
		t.Fatal(err)
	}
	if err = m.Enqueue(Job{ID: "j1", Domain: "b.example"}); err == nil {
		t.Fatal("accepted duplicate ID")
	}
	if err = m.Enqueue(Job{ID: "j2", Domain: "b.example"}); err != ErrQueueFull {
		t.Fatalf("want ErrQueueFull, got %v", err)
	}
}

func TestTargetedJobAndResultCallbackRetry(t *testing.T) {
	m, err := NewMemoryController(2, time.Minute, map[string]string{"p1": "0123456789abcdef01234567", "p2": "abcdef0123456789abcdef01"})
	if err != nil {
		t.Fatal(err)
	}
	if err = m.Enqueue(Job{ID: "targeted", Domain: "target.example", TargetProbeID: "p2"}); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := m.Claim(context.Background(), "p1"); err != nil || ok {
		t.Fatalf("wrong probe claimed targeted job: %v %v", ok, err)
	}
	job, ok, err := m.Claim(context.Background(), "p2")
	if err != nil || !ok || job.TargetProbeID != "p2" {
		t.Fatalf("targeted claim: %#v %v %v", job, ok, err)
	}
	called := 0
	m.SetResultCallback(func(ctx context.Context, r Result) error {
		called++
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if called == 1 {
			return errors.New("temporary sink failure")
		}
		return nil
	})
	result := Result{JobID: job.ID, ProbeID: "p2", Check: detector.Result{Domain: job.Domain}}
	if err = m.Submit(context.Background(), "p2", result); err == nil {
		t.Fatal("callback failure was ignored")
	}
	if _, ok, err = m.Claim(context.Background(), "p1"); err != nil || ok {
		t.Fatalf("target restriction lost after callback failure: %v %v", ok, err)
	}
	if err = m.Submit(context.Background(), "p2", result); err != nil {
		t.Fatal(err)
	}
	if called != 2 {
		t.Fatalf("callback calls=%d", called)
	}
	if _, ok := m.TakeResult(job.ID); !ok {
		t.Fatal("accepted result unavailable")
	}
}
