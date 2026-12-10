package sshservers

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"autodetect/internal/config"
	"autodetect/internal/foreignssh"
)

func testServer(id string) Server {
	return Server{ID: id, Name: "Узел " + id, ForeignSSHConfig: config.ForeignSSHConfig{Enabled: true, Host: "example.com", Port: 22, User: "root", KeyPath: filepath.Join(testRoot(), "key"), KnownHostsPath: filepath.Join(testRoot(), "known_hosts"), TimeoutSeconds: 3}}
}

func TestServerCountIsIndependentOfConcurrency(t *testing.T) {
	var servers []Server
	for i := 0; i < 30; i++ {
		servers = append(servers, testServer(fmt.Sprintf("host%d", i)))
	}
	m, err := New(Document{Items: servers, MaxParallel: 2}, nil, nil)
	if err != nil || len(m.Snapshot().Items) != 30 {
		t.Fatalf("server list still capped: %v", err)
	}
	if _, err = Normalize(Document{MaxParallel: -1}); err == nil {
		t.Fatal("negative concurrency accepted")
	}
}

func TestGlobalConcurrencyCoversBackgroundAndManualAndUpdatesLive(t *testing.T) {
	started := make(chan struct{}, 20)
	release := make(chan struct{})
	var active, peak atomic.Int32
	m, err := New(Document{Revision: 1, MaxParallel: 2, Items: []Server{testServer("one"), testServer("two"), testServer("three"), testServer("four")}}, func(context.Context, int64, Document) error { return nil }, func(ctx context.Context, _ config.ForeignSSHConfig, _ string) (foreignssh.Result, error) {
		n := active.Add(1)
		defer active.Add(-1)
		for old := peak.Load(); n > old; old = peak.Load() {
			if peak.CompareAndSwap(old, n) {
				break
			}
		}
		started <- struct{}{}
		select {
		case <-release:
			return foreignssh.Result{HTTPStatus: 503}, nil
		case <-ctx.Done():
			return foreignssh.Result{}, ctx.Err()
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{}, 3)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	go func() { _, _ = m.Check(ctx, "example.com"); done <- struct{}{} }()
	for i := 0; i < 2; i++ {
		select {
		case <-started:
		case <-ctx.Done():
			t.Fatal("checks did not start")
		}
	}
	go func() { _, _ = m.Test(ctx, "one", "example.com"); done <- struct{}{} }()
	select {
	case <-started:
		t.Fatal("manual test bypassed the global cap")
	case <-time.After(25 * time.Millisecond):
	}
	doc := m.Snapshot().Document
	doc.MaxParallel = 3
	if err = m.Replace(ctx, doc); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("increased cap not applied to waiting test")
	}
	if active.Load() != 3 {
		t.Fatal("unexpected active count")
	}
	close(release)
	for i := 0; i < 2; i++ {
		select {
		case <-done:
		case <-ctx.Done():
			t.Fatal("checks did not finish")
		}
	}
	if peak.Load() > 3 {
		t.Fatalf("exceeded cap: %d", peak.Load())
	}
}

func TestIncompleteForeignScanIsUnknown(t *testing.T) {
	items := []Server{testServer("one"), testServer("two"), testServer("three")}
	for i := range items {
		items[i].TimeoutSeconds = 1
		items[i].Host = fmt.Sprintf("host%d.example.com", i)
	}
	m, _ := New(Document{MaxParallel: 1, Items: items}, nil, func(ctx context.Context, c config.ForeignSSHConfig, _ string) (foreignssh.Result, error) {
		if c.Host == "host0.example.com" {
			return foreignssh.Result{HTTPStatus: 403}, nil
		}
		<-ctx.Done()
		return foreignssh.Result{}, ctx.Err()
	})
	if _, err := m.Check(context.Background(), "example.com"); err == nil {
		t.Fatal("partial denial vetoed before later hosts could be checked")
	}
}

func TestEarlySuccessDoesNotMarkCancelledSiblingUnhealthy(t *testing.T) {
	one, two := testServer("one"), testServer("two")
	two.Host = "second.example.com"
	bothStarted := make(chan struct{}, 2)
	release := make(chan struct{})
	cancelled := make(chan struct{})
	m, _ := New(Document{MaxParallel: 2, Items: []Server{one, two}}, nil, func(ctx context.Context, c config.ForeignSSHConfig, _ string) (foreignssh.Result, error) {
		bothStarted <- struct{}{}
		if c.Host == "example.com" {
			<-release
			return foreignssh.Result{Available: true, HTTPStatus: 200}, nil
		}
		<-ctx.Done()
		close(cancelled)
		return foreignssh.Result{}, ctx.Err()
	})
	done := make(chan struct{})
	go func() { _, _ = m.Check(context.Background(), "example.com"); close(done) }()
	<-bothStarted
	<-bothStarted
	close(release)
	<-done
	<-cancelled
	// Cancelled probes never publish health, even if they finish after Check.
	m.mu.RLock()
	_, marked := m.checks["two"]
	m.mu.RUnlock()
	if marked {
		t.Fatal("successful sibling caused a false SSH failure")
	}
}
func testRoot() string { p, _ := filepath.Abs("."); return p }
func TestSettingsPersistBeforePublishingAndRejectStaleEdits(t *testing.T) {
	fail := true
	saved := Document{}
	m, err := New(Document{Revision: 1, Items: []Server{testServer("one")}}, func(_ context.Context, old int64, d Document) error {
		if fail {
			return errors.New("db down")
		}
		saved = d
		return nil
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	d := m.Snapshot().Document
	d.Items = append(d.Items, testServer("two"))
	if err = m.Replace(context.Background(), d); err == nil {
		t.Fatal("database failure ignored")
	}
	if len(m.Snapshot().Items) != 1 {
		t.Fatal("failed save published settings")
	}
	fail = false
	if err = m.Replace(context.Background(), d); err != nil {
		t.Fatal(err)
	}
	if saved.Revision != 2 || len(m.Snapshot().Items) != 2 {
		t.Fatal("save not published")
	}
	if err = m.Replace(context.Background(), d); !errors.Is(err, ErrConflict) {
		t.Fatal("stale edit overwrote settings")
	}
	snapshot := m.Snapshot()
	snapshot.Items[0].Host = "changed.example.com"
	if m.Snapshot().Items[0].Host != "example.com" {
		t.Fatal("snapshot leaks mutable settings")
	}
}
func TestParallelSSHControlsAndOptionalFailures(t *testing.T) {
	for _, mode := range []string{"one-success", "all-unavailable", "known-denial"} {
		t.Run(mode, func(t *testing.T) {
			started := make(chan string, 2)
			release := make(chan struct{})
			m, e := New(Document{Items: []Server{testServer("one"), testServer("two")}}, nil, func(_ context.Context, c config.ForeignSSHConfig, _ string) (foreignssh.Result, error) {
				started <- c.KeyPath
				<-release
				if mode == "one-success" {
					return foreignssh.Result{HTTPStatus: 200, Available: true}, nil
				}
				if mode == "known-denial" {
					return foreignssh.Result{HTTPStatus: 503}, nil
				}
				return foreignssh.Result{}, errors.New("ssh offline")
			})
			if e != nil {
				t.Fatal(e)
			}
			done := make(chan error, 1)
			go func() {
				r, err := m.Check(context.Background(), "example.com")
				if mode == "one-success" && !r.Available {
					err = errors.New("success lost")
				}
				if mode == "known-denial" && (err != nil || r.Available) {
					err = errors.New("denial lost")
				}
				if mode == "all-unavailable" && err == nil {
					err = errors.New("outage must be unknown")
				} else if mode == "all-unavailable" {
					err = nil
				}
				done <- err
			}()
			<-started
			<-started
			close(release)
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}
func TestDeletedHostDoesNotRegainHealthFromInflightCheck(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	m, _ := New(Document{Revision: 1, Items: []Server{testServer("one")}}, func(context.Context, int64, Document) error { return nil }, func(context.Context, config.ForeignSSHConfig, string) (foreignssh.Result, error) {
		close(started)
		<-release
		return foreignssh.Result{Available: true}, nil
	})
	done := make(chan struct{})
	go func() { _, _ = m.Test(context.Background(), "one", "example.com"); close(done) }()
	<-started
	if err := m.Replace(context.Background(), Document{Revision: 1, Items: []Server{}}); err != nil {
		t.Fatal(err)
	}
	close(release)
	<-done
	if len(m.Snapshot().Checks) != 0 {
		t.Fatal("deleted host restored by inflight result")
	}
}

func TestRecoverReadOnlyManagerAfterStorageReturns(t *testing.T) {
	m, _ := New(Document{Items: []Server{}}, nil, nil)
	restored, _ := New(Document{Revision: 8, Items: []Server{testServer("one")}}, func(context.Context, int64, Document) error { return nil }, nil)
	m.Activate(restored)
	doc := m.Snapshot().Document
	if doc.Revision != 8 || len(doc.Items) != 1 {
		t.Fatal("saved settings not recovered")
	}
	if err := m.Replace(context.Background(), doc); err != nil {
		t.Fatal("editing not restored", err)
	}
	m.Activate(restored)
	if m.Snapshot().Revision != 9 {
		t.Fatal("recovery overwrote a newer edit")
	}
}
