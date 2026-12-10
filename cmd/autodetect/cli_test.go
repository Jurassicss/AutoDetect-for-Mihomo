package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"autodetect/internal/config"
)

func TestRedactedConfig(t *testing.T) {
	c := config.Config{DatabaseURL: "postgres://alice:secret@db.example/x", ProbeTokens: map[string]string{"probe": "hidden"}}
	v := redactedConfig(c)
	if strings.Contains(v.DatabaseURL, "secret") || strings.Contains(v.DatabaseURL, "alice") || v.ProbeTokens != nil {
		t.Fatalf("secrets leaked: %#v", v)
	}
}
func TestFiltersSetRejectsWrongRoot(t *testing.T) {
	path := filepath.Join(t.TempDir(), "filters.yaml")
	if err := os.WriteFile(path, []byte("filters:\n  exclude:\n    tld: [ru]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := runFiltersCLI(config.Config{}, []string{"set", path}); err == nil {
		t.Fatal("accepted full config as filter document")
	}
}
func TestCLIArgumentValidation(t *testing.T) {
	for _, args := range [][]string{nil, {"check"}, {"rules"}, {"xui"}, {"domains"}, {"domains", "list", "blocked", "-1"}, {"domains", "proxy"}, {"filters"}, {"filters", "set"}} {
		if err := runCLICommand(config.Config{}, args); err == nil {
			t.Errorf("expected invalid args for %v", args)
		}
	}
}
