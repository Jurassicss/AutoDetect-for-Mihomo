package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestVerificationIntervals(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("verification:\n  enabled: true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !c.Verification.Enabled || c.Verification.RecheckInterval() != 24*time.Hour || c.Verification.MinimumSpacing() != 2*time.Second || c.Verification.ConfirmationInterval() != 2*time.Second {
		t.Fatalf("defaults: %+v", c.Verification)
	}
	if err := os.WriteFile(path, []byte("verification:\n  enabled: true\n  minimum_spacing_seconds: -1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = Load(path); err == nil {
		t.Fatal("accepted negative request spacing")
	}
	if err := os.WriteFile(path, []byte("verification:\n  enabled: true\n  minimum_spacing_seconds: 1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = Load(path); err != nil {
		t.Fatalf("rejected one-second local check spacing: %v", err)
	}
	if err := os.WriteFile(path, []byte("verification:\n  enabled: true\n  confirmation_interval_seconds: -1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = Load(path); err == nil {
		t.Fatal("accepted a too-short confirmation interval")
	}
	if err := os.WriteFile(path, []byte("verification:\n  enabled: true\n  candidate_interval_seconds: 90000\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = Load(path); err == nil {
		t.Fatal("accepted candidate interval beyond confirmation window")
	}
}

func TestForeignSSHConfiguration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	body := "verification:\n  foreign_ssh:\n    enabled: true\n    host: example.com\n    user: root\n    key_path: '" + filepath.Join(t.TempDir(), "key") + "'\n    known_hosts_path: '" + filepath.Join(t.TempDir(), "known_hosts") + "'\n"
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil || c.Verification.ForeignSSH.Port != 22 || c.Verification.ForeignSSH.TimeoutSeconds != 3 {
		t.Fatalf("SSH defaults: %+v %v", c.Verification.ForeignSSH, err)
	}
	body = "verification:\n  foreign_ssh:\n    enabled: true\n    host: '-oProxyCommand=bad'\n    user: root\n"
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("accepted unsafe SSH config")
	}
}
