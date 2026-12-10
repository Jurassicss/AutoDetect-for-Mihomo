package classifier

import (
	"autodetect/internal/detector"
	"context"
	"fmt"
	"testing"
	"time"
)

type fakeRepo struct {
	manual string
	saved  []Decision
}
type historyRepo struct {
	*fakeRepo
	history []ProbeResult
	calls   int
}

func (f *historyRepo) RecentResults(_ context.Context, _ string, _ time.Time) ([]ProbeResult, error) {
	f.calls++
	return f.history, nil
}

func (f *fakeRepo) ManualOverride(context.Context, string) (string, error) { return f.manual, nil }
func (f *fakeRepo) SaveDecision(_ context.Context, _ string, d Decision) error {
	f.saved = append(f.saved, d)
	return nil
}

func TestPipelineDeduplicatesProbeRetriesAndHonorsManual(t *testing.T) {
	now := time.Now()
	repo := &fakeRepo{}
	p := NewPipeline(repo, Policy{})
	r := ProbeResult{JobID: "job-1", ProbeID: "ru1", Country: "RU", CheckedAt: now, Check: detector.Result{Domain: "Example.COM.", Error: "TCP 443 timeout"}}
	_, e := p.Add(context.Background(), r, now)
	if e != nil {
		t.Fatal(e)
	}
	r.CheckedAt = now.Add(time.Second)
	r.JobID = "job-2"
	d, e := p.Add(context.Background(), r, now.Add(time.Second))
	if e != nil || d.Status == "blocked" {
		t.Fatalf("unexpected: %+v %v", d, e)
	}
	repo.manual = "direct"
	savedBefore := len(repo.saved)
	d, e = p.Add(context.Background(), r, now.Add(2*time.Second))
	if e != nil || d.Status != "manual_direct" {
		t.Fatalf("manual override: %+v %v", d, e)
	}
	if len(repo.saved) != savedBefore {
		t.Fatal("automatic pipeline overwrote a manual decision")
	}
}

func TestPipelineHydratesRecentHistoryOnce(t *testing.T) {
	now := time.Now()
	base := &fakeRepo{}
	repo := &historyRepo{fakeRepo: base, history: []ProbeResult{{JobID: "old-ru", ProbeID: "ru", Country: "RU", CheckedAt: now.Add(-6 * time.Minute), Check: detector.Result{Domain: "example.com", Error: "TCP 443 timeout"}}, {JobID: "old-foreign", ProbeID: "de", Country: "DE", CheckedAt: now.Add(-6 * time.Minute), Check: detector.Result{Domain: "example.com", TCP443: true, TLS: true, HTTPStatus: 200}}, {JobID: "older-foreign", ProbeID: "de", Country: "DE", CheckedAt: now.Add(-12 * time.Minute), Check: detector.Result{Domain: "example.com", TCP443: true, TLS: true, HTTPStatus: 200}}}}
	p := NewPipeline(repo, Policy{})
	r := ProbeResult{JobID: "new-ru", ProbeID: "ru", Country: "RU", CheckedAt: now, Check: detector.Result{Domain: "example.com", Error: "TCP 443 timeout"}}
	d, e := p.Add(context.Background(), r, now)
	if e != nil {
		t.Fatal(e)
	}
	if d.Status != "blocked" {
		t.Fatalf("history not used: %+v", d)
	}
	_, _ = p.Add(context.Background(), ProbeResult{JobID: "newer", ProbeID: "ru", Country: "RU", CheckedAt: now.Add(time.Minute), Check: r.Check}, now.Add(time.Minute))
	if repo.calls != 1 {
		t.Fatalf("history calls=%d", repo.calls)
	}
}

func TestBlockedRequiresRepeatedRegionalEvidence(t *testing.T) {
	now := time.Now()
	mk := func(id, c string, status int) ProbeResult {
		check := detector.Result{TCP443: status != 0, TLS: status != 0, HTTPStatus: status}
		if status == 0 {
			check.Error = "TCP 443 timeout"
		}
		return ProbeResult{JobID: id + "-job", ProbeID: id, Country: c, CheckedAt: now, Check: check}
	}
	d := Classify([]ProbeResult{mk("ru1", "RU", 0), mk("for1", "DE", 200)}, "", now, Policy{})
	if d.Status == "blocked" {
		t.Fatal("single results cannot block")
	}
	results := []ProbeResult{mk("ru1", "RU", 0), mk("ru1", "RU", 0), mk("f1", "DE", 200), mk("f1", "DE", 200)}
	results[1].JobID = "ru-retry"
	results[1].CheckedAt = now.Add(6 * time.Minute)
	results[3].JobID = "foreign-retry"
	results[3].CheckedAt = now.Add(6 * time.Minute)
	d = Classify(results, "", now.Add(7*time.Minute), Policy{})
	if d.Status != "blocked" {
		t.Fatalf("got %s", d.Status)
	}
}
func Test403429AndManualOverride(t *testing.T) {
	now := time.Now()
	rs := []ProbeResult{}
	for _, p := range []struct{ id, c string }{{"r1", "RU"}, {"r2", "RU"}, {"f1", "DE"}, {"f2", "US"}} {
		rs = append(rs, ProbeResult{JobID: p.id + "-job", ProbeID: p.id, Country: p.c, CheckedAt: now, Check: detector.Result{TCP443: true, TLS: true, HTTPStatus: 403}})
	}
	if d := Classify(rs, "", now, Policy{}); d.Status == "blocked" {
		t.Fatal("403 classified blocked")
	}
	d := Classify(nil, "direct", now, Policy{})
	if d.Status != "manual_direct" {
		t.Fatal("manual override lost")
	}
}
func TestRegional403AndHTTP80DoNotProveBlocking(t *testing.T) {
	now := time.Now()
	results := []ProbeResult{}
	for i, seconds := range []int{0, 360} {
		at := now.Add(time.Duration(seconds) * time.Second)
		results = append(results, ProbeResult{JobID: fmt.Sprintf("ru-%d", i), ProbeID: "ru", Country: "RU", CheckedAt: at, Check: detector.Result{TCP443: true, TLS: true, HTTPStatus: 403}})
		results = append(results, ProbeResult{JobID: fmt.Sprintf("foreign-%d", i), ProbeID: "foreign", Country: "DE", CheckedAt: at, Check: detector.Result{TCP443: true, TLS: true, HTTPStatus: 200}})
	}
	if d := Classify(results, "", now.Add(7*time.Minute), Policy{}); d.Status == "blocked" {
		t.Fatalf("403 falsely blocked: %+v", d)
	}
	for i := range results {
		if results[i].Country == "RU" {
			results[i].Check = detector.Result{TCP80: true, HTTPStatus: 200, Error: "TCP 443 timeout"}
		}
	}
	if d := Classify(results, "", now.Add(7*time.Minute), Policy{}); d.Status == "blocked" {
		t.Fatalf("HTTP 80 reachable falsely blocked: %+v", d)
	}
}

func TestRepeatedJobsFromSingleProbePerRegion(t *testing.T) {
	now := time.Now()
	mk := func(id, probe, c string, at time.Time, status int) ProbeResult {
		check := detector.Result{HTTPStatus: status, TCP443: status != 0, TLS: status != 0}
		if status == 0 {
			check.Error = "TCP 443 timeout"
		}
		return ProbeResult{JobID: id, ProbeID: probe, Country: c, CheckedAt: at, Check: check}
	}
	rs := []ProbeResult{mk("r1", "ru", "RU", now, 0), mk("r2", "ru", "RU", now.Add(6*time.Minute), 0), mk("f1", "foreign", "DE", now, 200), mk("f2", "foreign", "DE", now.Add(6*time.Minute), 200)}
	if d := Classify(rs, "", now.Add(7*time.Minute), Policy{}); d.Status != "blocked" {
		t.Fatalf("got %s", d.Status)
	}
	rs[1].JobID = rs[0].JobID
	if d := Classify(rs, "", now.Add(7*time.Minute), Policy{}); d.Status == "blocked" {
		t.Fatal("duplicate job counted twice")
	}
}

func TestRuOnlyUnavailableAndGeoRestricted(t *testing.T) {
	now := time.Now()
	makePair := func(country string, check detector.Result) []ProbeResult {
		return []ProbeResult{
			{JobID: country + "-1", ProbeID: country, Country: country, CheckedAt: now, Check: check},
			{JobID: country + "-2", ProbeID: country, Country: country, CheckedAt: now.Add(6 * time.Minute), Check: check},
		}
	}
	ok := detector.Result{TCP443: true, TLS: true, HTTPStatus: 200}
	fail := detector.Result{Error: "TCP 443 timeout"}
	geo := detector.Result{TCP443: true, TLS: true, HTTPStatus: 451}
	for _, tc := range []struct {
		ru, foreign detector.Result
		want        string
	}{
		{ok, fail, "ru_only"},
		{fail, fail, "unavailable"},
		{ok, geo, "geo_restricted"},
	} {
		got := Classify(append(makePair("RU", tc.ru), makePair("DE", tc.foreign)...), "", now.Add(7*time.Minute), Policy{})
		if got.Status != tc.want {
			t.Errorf("want %s, got %+v", tc.want, got)
		}
	}
}

func TestIncompleteRedirectAndChallengeAreNotReachability(t *testing.T) {
	for _, r := range []detector.Result{{TCP443: true, TLS: true, HTTPStatus: 308}, {TCP443: true, TLS: true, HTTPStatus: 302, Error: "redirect limit exceeded"}, {TCP443: true, TLS: true, HTTPStatus: 200, Error: "HTTP response incomplete"}, {TCP443: true, TLS: true, HTTPStatus: 200, BotChallenge: true}, {TCP443: true, TLS: true, HTTPStatus: 200, RegionalBlock: true}, {TCP80: true, HTTPStatus: 200, Error: "HTTP response incomplete"}, {TCP80: true, HTTPStatus: 200, Error: "redirect location too long"}} {
		if got := observationState(r); got != 0 {
			t.Fatalf("ambiguous result became evidence: %+v state=%d", r, got)
		}
	}
}
