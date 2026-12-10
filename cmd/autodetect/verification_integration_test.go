package main

import (
	"autodetect/internal/config"
	"autodetect/internal/detector"
	"autodetect/internal/filters"
	"autodetect/internal/rules"
	"autodetect/internal/verification"
	"context"
	"fmt"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestAutomaticRecoveryPublishesRemovalAndPreservesManualProxy(t *testing.T) {
	dsn := os.Getenv("AUTODETECT_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set AUTODETECT_TEST_DATABASE_URL for isolated PostgreSQL integration test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	schema := fmt.Sprintf("autodetect_recovery_%d", time.Now().UnixNano())
	ident := pgx.Identifier{schema}.Sanitize()
	if _, err = admin.Exec(ctx, "CREATE SCHEMA "+ident); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = admin.Exec(context.Background(), "DROP SCHEMA "+ident+" CASCADE") }()
	pc, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	pc.ConnConfig.RuntimeParams["search_path"] = schema
	db, err := pgxpool.NewWithConfig(ctx, pc)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	paths, err := filepath.Glob(filepath.Join("..", "..", "migrations", "*.sql"))
	if err != nil || len(paths) == 0 {
		t.Fatal("migrations unavailable", err)
	}
	for _, path := range paths {
		body, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = db.Exec(ctx, string(body)); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
	}
	matcher, err := filters.New(filters.Config{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var ref atomic.Pointer[filters.Matcher]
	ref.Store(matcher)
	store := rules.NewStore(t.TempDir())
	cfg := config.VerificationConfig{ConfirmationIntervalSeconds: 2, CandidateIntervalSeconds: 20, ErrorIntervalSeconds: 60, RecheckIntervalSeconds: 86400}
	const automatic = "recovery.example.com"
	const manual = "manual.example.com"
	var id, manualID int64
	if err = db.QueryRow(ctx, `INSERT INTO domains(domain,status,confidence) VALUES($1,'blocked',.9) RETURNING id`, automatic).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if err = db.QueryRow(ctx, `INSERT INTO domains(domain,status,confidence,manual_override) VALUES($1,'manual_proxy',1,'proxy') RETURNING id`, manual).Scan(&manualID); err != nil {
		t.Fatal(err)
	}
	for _, domainID := range []int64{id, manualID} {
		if _, err = db.Exec(ctx, `INSERT INTO external_verifications(domain_id,verdict,streak,confirmed_verdict,last_checked) VALUES($1,'blocked',2,'blocked',now()-interval '10 seconds')`, domainID); err != nil {
			t.Fatal(err)
		}
	}
	if err = rebuildRules(ctx, db, store, &ref, true); err != nil {
		t.Fatal(err)
	}
	if !publishedProxyRule(store, automatic) || !publishedProxyRule(store, manual) {
		t.Fatal("initial rules missing")
	}
	local := detector.Result{TCP443: true, TLS: true, NodeReachable: true, HTTPStatus: 404, PageState: "page_error"}
	a := assessLocal(local, detector.Result{}, false, nil)
	if a.Outcome != verification.Reachable {
		t.Fatal("ordinary404 not recognized as network recovery")
	}
	ev := []verification.Evidence{{Source: "controller-local", HTTPStatus: 404, NodeReachable: true, PageState: "page_error", Reason: a.Reason, ReasonCode: a.Code}}
	load := func(domainID int64) verificationCandidate {
		var d verificationCandidate
		err := db.QueryRow(ctx, `SELECT d.id,d.domain,d.status,v.verdict,v.streak,v.last_checked FROM domains d JOIN external_verifications v ON v.domain_id=d.id WHERE d.id=$1`, domainID).Scan(&d.id, &d.domain, &d.status, &d.verdict, &d.streak, &d.lastChecked)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	if err = saveVerificationResult(ctx, db, cfg, store, &ref, load(id), a.Outcome, ev); err != nil {
		t.Fatal(err)
	}
	if !publishedProxyRule(store, automatic) {
		t.Fatal("one RU success removed published proxy")
	}
	// Move only this test measurement's time; avoid sleeps and production records.
	if _, err = db.Exec(ctx, `UPDATE external_verifications SET last_checked=$2 WHERE domain_id=$1`, id, time.Now().UTC().Add(-3*time.Second)); err != nil {
		t.Fatal(err)
	}
	if err = saveVerificationResult(ctx, db, cfg, store, &ref, load(id), a.Outcome, ev); err != nil {
		t.Fatal(err)
	}
	if publishedProxyRule(store, automatic) {
		t.Fatal("two RU404 successes did not remove automatic proxy")
	}
	if d := load(id); d.status != "available" || d.verdict != "reachable" || d.streak != 2 {
		t.Fatalf("recovery not persisted: %+v", d)
	}
	// The final SQL guard protects a manual override arriving during a round.
	stale := load(manualID)
	stale.verdict = "reachable"
	stale.streak = 1
	old := time.Now().Add(-3 * time.Second)
	stale.lastChecked = &old
	if err = saveVerificationResult(ctx, db, cfg, store, &ref, stale, a.Outcome, ev); err != nil {
		t.Fatal(err)
	}
	if err = rebuildRules(ctx, db, store, &ref, true); err != nil {
		t.Fatal(err)
	}
	if !publishedProxyRule(store, manual) || load(manualID).status != "manual_proxy" {
		t.Fatal("manual proxy was removed by recovery")
	}
}
