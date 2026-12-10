package storage

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"autodetect/internal/classifier"
	"autodetect/internal/detector"
	"autodetect/internal/probe"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestProbePersistenceAndManualPriority(t *testing.T) {
	dsn := os.Getenv("AUTODETECT_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set AUTODETECT_TEST_DATABASE_URL for PostgreSQL integration test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	store, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	domain, probeID := "autodetect-test-"+suffix+".example", "autodetect-test-"+suffix
	defer func() {
		_, _ = store.pool.Exec(context.Background(), `DELETE FROM domains WHERE domain=$1`, domain)
		_, _ = store.pool.Exec(context.Background(), `DELETE FROM probes WHERE id=$1`, probeID)
	}()
	if err := store.Observe(ctx, domain, nil); err != nil {
		t.Fatal(err)
	}
	var domainID int64
	if err := store.pool.QueryRow(ctx, `SELECT id FROM domains WHERE domain=$1`, domain).Scan(&domainID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.pool.Exec(ctx, `INSERT INTO external_verifications(domain_id,verdict,streak,last_error) VALUES($1,'',0,'')`, domainID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.pool.Exec(ctx, `INSERT INTO external_measurements(domain_id,outcome,evidence) VALUES($1,'inconclusive',$2::jsonb)`, domainID, `[{"source":"controller-local","country":"RU","status":"finished","http_status":404}]`); err != nil {
		t.Fatal(err)
	}
	listed, _, err := store.SearchDomains(ctx, domain, "", 10, 0)
	if err != nil || len(listed) != 1 || !strings.Contains(listed[0].Reason, "404") {
		t.Fatalf("list reason for reachable node/page 404: %+v err=%v", listed, err)
	}
	makeResult := func(jobID, country string, checkedAt time.Time) probe.Result {
		return probe.Result{JobID: jobID, ProbeID: probeID, Metadata: probe.Metadata{Country: country}, CheckedAt: checkedAt, Check: detector.Result{Domain: domain, TCP443: true, TLS: true, HTTPStatus: 200}}
	}
	first := makeResult("job-a-"+suffix, "RU", time.Now().Add(-10*time.Minute))
	first.Check.TCP443 = false
	first.Check.TLS = false
	first.Check.HTTPStatus = 0
	first.Check.Error = "TCP 443 timeout"
	second := makeResult("job-b-"+suffix, "DE", time.Now())
	for _, r := range []probe.Result{first, second, first} {
		if err := store.RecordProbeResult(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	results, err := store.RecentResults(ctx, domain, time.Now().Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 2 || results[0].Country != "DE" || results[1].Country != "RU" {
		t.Fatalf("expected two immutable regional checks, got %+v", results)
	}
	if results[1].Check.Error != "TCP 443 timeout" || results[1].Check.TCP443 {
		t.Fatalf("failed check was not restored: %+v", results[1].Check)
	}
	if err := store.SetStatus(ctx, domain, "manual_proxy", 1); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveDecision(ctx, domain, classifier.Decision{Status: "blocked", Confidence: .9}); err != nil {
		t.Fatal(err)
	}
	d, err := store.GetDomain(ctx, domain)
	if err != nil {
		t.Fatal(err)
	}
	if d.Status != "manual_proxy" {
		t.Fatalf("manual decision overwritten: %s", d.Status)
	}
	manual, err := store.GetDomain(ctx, domain)
	if err != nil || !strings.Contains(manual.Reason, "вручную") {
		t.Fatalf("manual route reason should take precedence: %+v err=%v", manual, err)
	}
}

func TestDeleteOldChecksUsesBoundedBatch(t *testing.T) {
	dsn := os.Getenv("AUTODETECT_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set AUTODETECT_TEST_DATABASE_URL for PostgreSQL integration test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	schema := fmt.Sprintf("autodetect_retention_test_%d", time.Now().UnixNano())
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = admin.Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE") }()

	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if _, err := pool.Exec(ctx, `CREATE TABLE checks (id BIGSERIAL PRIMARY KEY, checked_at TIMESTAMPTZ NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	cutoff := time.Now().UTC().Add(-time.Hour)
	old := cutoff.Add(-time.Hour)
	for i := 0; i < 3; i++ {
		if _, err := pool.Exec(ctx, `INSERT INTO checks(checked_at) VALUES($1)`, old.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := pool.Exec(ctx, `INSERT INTO checks(checked_at) VALUES($1)`, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	store := &Store{pool: pool}
	deleted, err := store.DeleteOldChecks(ctx, cutoff, 2)
	if err != nil || deleted != 2 {
		t.Fatalf("first cleanup deleted %d, err=%v; want 2", deleted, err)
	}
	var stale int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM checks WHERE checked_at < $1`, cutoff).Scan(&stale); err != nil {
		t.Fatal(err)
	}
	if stale != 1 {
		t.Fatalf("first cleanup left %d old rows, want 1", stale)
	}
	deleted, err = store.DeleteOldChecks(ctx, cutoff, 2)
	if err != nil || deleted != 1 {
		t.Fatalf("second cleanup deleted %d, err=%v; want 1", deleted, err)
	}
	var total int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM checks`).Scan(&total); err != nil {
		t.Fatal(err)
	}
	if total != 1 {
		t.Fatalf("cleanup removed a recent row or left stale rows: %d remain", total)
	}
	if _, err := store.DeleteOldChecks(ctx, cutoff, 0); err == nil {
		t.Fatal("zero cleanup limit should be rejected")
	}
}
