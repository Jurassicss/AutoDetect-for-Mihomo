package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"autodetect/internal/rules"
)

func TestPGCommandEnvSeparatesPasswordFromArguments(t *testing.T) {
	env, database, err := pgCommandEnv("postgres://dbuser:pa%24ss@127.0.0.1:15432/autodetect?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	if database != "autodetect" {
		t.Fatalf("database = %q", database)
	}
	joined := strings.Join(env, "\n")
	for _, want := range []string{"PGHOST=127.0.0.1", "PGPORT=15432", "PGUSER=dbuser", "PGPASSWORD=pa$ss", "PGSSLMODE=disable"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %q", want)
		}
	}
	for _, raw := range []string{"", "postgres://localhost", "http://localhost/x", "postgres://localhost/a/b"} {
		if _, _, err := pgCommandEnv(raw); err == nil {
			t.Fatalf("accepted invalid URL %q", raw)
		}
	}
}

func TestRuleBackupRejectsLinks(t *testing.T) {
	src := t.TempDir()
	snapshot, err := rules.Build([]string{"example.com"}, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	if err := rules.NewStore(src).Publish(snapshot); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "rules")
	if err := copyRules(src, dst); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dst, "proxy-domains.yaml"))
	if err != nil || string(b) != string(snapshot.Domains) {
		t.Fatalf("copied rule: %q, %v", b, err)
	}
	if err := validateRuleSnapshot(dst); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(src, "proxy-domains.yaml"), filepath.Join(src, "linked.yaml")); err == nil {
		if _, err := validatedRuleNames(src); err == nil {
			t.Fatal("accepted a symlink in the rules directory")
		}
	}
}
