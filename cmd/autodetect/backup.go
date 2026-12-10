package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"autodetect/internal/config"
	"autodetect/internal/rules"
)

const backupFormat = 1

type backupManifest struct {
	Format    int       `json:"format"`
	CreatedAt time.Time `json:"created_at"`
}

// Backups are directories so operators can inspect the database dump, rule
// snapshots and the reference configuration before restoring anything.
func runBackup(c config.Config, configPath string, args []string) error {
	if len(args) > 1 {
		return errors.New("usage: autodetect backup [DIRECTORY]")
	}
	target := "autodetect-backup-" + time.Now().UTC().Format("20060102-150405")
	if len(args) == 1 {
		target = args[0]
	}
	abs, err := filepath.Abs(target)
	if err != nil {
		return err
	}
	if _, err := os.Lstat(abs); err == nil {
		return fmt.Errorf("backup destination already exists: %s", abs)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	parent := filepath.Dir(abs)
	if err := os.MkdirAll(parent, 0700); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(parent, ".autodetect-backup-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	env, database, err := pgCommandEnv(c.DatabaseURL)
	if err != nil {
		return err
	}
	cmd := exec.Command("pg_dump", "--format=custom", "--no-owner", "--no-acl", "--file", filepath.Join(tmp, "db.dump"), "--dbname", database)
	cmd.Env = env
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("pg_dump failed (install a compatible PostgreSQL client and check database access): %w", err)
	}
	if err := copyRegular(configPath, filepath.Join(tmp, "config.yaml")); err != nil {
		return fmt.Errorf("backup configuration: %w", err)
	}
	if err := copyRules(c.RulesDir, filepath.Join(tmp, "rules")); err != nil {
		return fmt.Errorf("backup rules: %w", err)
	}
	if err := validateRuleSnapshot(filepath.Join(tmp, "rules")); err != nil {
		return fmt.Errorf("backup rules changed during copy; stop the service and retry: %w", err)
	}
	b, err := json.Marshal(backupManifest{Format: backupFormat, CreatedAt: time.Now().UTC()})
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(tmp, "manifest.json"), b, 0600); err != nil {
		return err
	}
	if err := os.Rename(tmp, abs); err != nil {
		return err
	}
	fmt.Println(abs)
	return nil
}

// Restore requires an explicit --force and an offline service. pg_restore runs
// in one transaction so a database error does not leave a partial restore.
func runRestore(c config.Config, args []string) error {
	if len(args) != 2 || args[1] != "--force" {
		return errors.New("usage: autodetect restore DIRECTORY --force (stop AutoDetect first)")
	}
	source, err := filepath.Abs(args[0])
	if err != nil {
		return err
	}
	manifestBytes, err := os.ReadFile(filepath.Join(source, "manifest.json"))
	if err != nil {
		return fmt.Errorf("read backup manifest: %w", err)
	}
	var manifest backupManifest
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil || manifest.Format != backupFormat {
		return errors.New("unsupported backup format")
	}
	if err := requireRegular(filepath.Join(source, "db.dump")); err != nil {
		return err
	}
	ruleNames, err := validatedRuleNames(filepath.Join(source, "rules"))
	if err != nil {
		return err
	}
	if err := validateRuleSnapshot(filepath.Join(source, "rules")); err != nil {
		return fmt.Errorf("invalid backup rules: %w", err)
	}
	staging, err := stageRules(c.RulesDir, filepath.Join(source, "rules"), ruleNames)
	if err != nil {
		return err
	}
	cleanupStaging := true
	defer func() {
		if cleanupStaging {
			os.RemoveAll(staging)
		}
	}()
	env, database, err := pgCommandEnv(c.DatabaseURL)
	if err != nil {
		return err
	}
	cmd := exec.Command("pg_restore", "--exit-on-error", "--single-transaction", "--clean", "--if-exists", "--no-owner", "--no-acl", "--dbname", database, filepath.Join(source, "db.dump"))
	cmd.Env = env
	oldRules := filepath.Join(staging, "old")
	hadOldRules := true
	if err := os.Rename(c.RulesDir, oldRules); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("move old rules: %w", err)
		}
		hadOldRules = false
	}
	if err := os.Rename(filepath.Join(staging, "new"), c.RulesDir); err != nil {
		if hadOldRules {
			if rollbackErr := os.Rename(oldRules, c.RulesDir); rollbackErr != nil {
				cleanupStaging = false
				return fmt.Errorf("install restored rules: %w; old rules preserved at %s: %v", err, oldRules, rollbackErr)
			}
		}
		return fmt.Errorf("install restored rules: %w", err)
	}
	if err := cmd.Run(); err != nil {
		if rollbackErr := os.Rename(c.RulesDir, filepath.Join(staging, "new")); rollbackErr != nil {
			cleanupStaging = false
			return fmt.Errorf("pg_restore failed (database transaction rolled back): %w; could not move new rules out of %s: %v", err, c.RulesDir, rollbackErr)
		}
		if hadOldRules {
			if rollbackErr := os.Rename(oldRules, c.RulesDir); rollbackErr != nil {
				cleanupStaging = false
				return fmt.Errorf("pg_restore failed (database transaction rolled back): %w; old rules preserved at %s: %v", err, oldRules, rollbackErr)
			}
		}
		return fmt.Errorf("pg_restore failed; database transaction and rules rolled back: %w", err)
	}
	fmt.Println("Database and rules restored. Review backup/config.yaml, restore secrets separately, then start AutoDetect.")
	return nil
}

func pgCommandEnv(raw string) ([]string, string, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") || u.Hostname() == "" {
		return nil, "", errors.New("database_url must be a PostgreSQL URL")
	}
	database, err := url.PathUnescape(strings.TrimPrefix(u.EscapedPath(), "/"))
	if err != nil || database == "" || strings.Contains(database, "/") {
		return nil, "", errors.New("database_url must contain one database name")
	}
	username := ""
	password := ""
	if u.User != nil {
		username = u.User.Username()
		password, _ = u.User.Password()
	}
	port := u.Port()
	if port == "" {
		port = "5432"
	}
	var env []string
	for _, item := range os.Environ() {
		key, _, _ := strings.Cut(item, "=")
		if !strings.HasPrefix(strings.ToUpper(key), "PG") {
			env = append(env, item)
		}
	}
	env = append(env,
		"PGHOST="+u.Hostname(), "PGPORT="+port,
		"PGUSER="+username, "PGPASSWORD="+password,
		"PGDATABASE="+database, "PGCONNECT_TIMEOUT=10")
	for queryKey, pgKey := range map[string]string{
		"sslmode": "PGSSLMODE", "sslrootcert": "PGSSLROOTCERT",
		"sslcert": "PGSSLCERT", "sslkey": "PGSSLKEY",
		"channel_binding": "PGCHANNELBINDING", "gssencmode": "PGGSSENCMODE",
		"target_session_attrs": "PGTARGETSESSIONATTRS",
	} {
		if value := u.Query().Get(queryKey); value != "" {
			env = append(env, pgKey+"="+value)
		}
	}
	return env, database, nil
}

func copyRules(src, dst string) error {
	names, err := validatedRuleNames(src)
	if errors.Is(err, os.ErrNotExist) {
		return os.MkdirAll(dst, 0700)
	}
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dst, 0700); err != nil {
		return err
	}
	if len(names) == 0 {
		return nil
	}
	store := rules.NewStore(src)
	if err := store.Load(); err != nil {
		return err
	}
	snapshot := store.Current()
	if err := copyRegular(filepath.Join(src, "snapshot.json"), filepath.Join(dst, "snapshot.json")); err != nil {
		return err
	}
	for name, data := range map[string][]byte{"proxy-domains.yaml": snapshot.Domains, "proxy-ips.yaml": snapshot.IPs, "direct-domains.yaml": snapshot.DirectDomains} {
		if name == "direct-domains.yaml" && len(data) == 0 {
			continue
		}
		if err := os.WriteFile(filepath.Join(dst, name), data, 0600); err != nil {
			return err
		}
	}
	return nil
}

func validatedRuleNames(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var names []string
	allowed := map[string]bool{"snapshot.json": true, "proxy-domains.yaml": true, "proxy-ips.yaml": true, "direct-domains.yaml": true}
	for _, entry := range entries {
		if !allowed[entry.Name()] || !entry.Type().IsRegular() {
			return nil, fmt.Errorf("unexpected or non-regular rule file %q", entry.Name())
		}
		names = append(names, entry.Name())
	}
	return names, nil
}

func validateRuleSnapshot(dir string) error {
	names, err := validatedRuleNames(dir)
	if err != nil {
		return err
	}
	if len(names) == 0 {
		return nil
	}
	store := rules.NewStore(dir)
	if err := store.Load(); err != nil {
		return err
	}
	snapshot := store.Current()
	for name, want := range map[string][]byte{
		"proxy-domains.yaml":  snapshot.Domains,
		"proxy-ips.yaml":      snapshot.IPs,
		"direct-domains.yaml": snapshot.DirectDomains,
	} {
		if name == "direct-domains.yaml" && len(want) == 0 {
			if _, err := os.Lstat(filepath.Join(dir, name)); err == nil {
				return fmt.Errorf("stale provider %s", name)
			} else if !errors.Is(err, os.ErrNotExist) {
				return err
			}
			continue
		}
		got, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || !bytes.Equal(got, want) {
			return fmt.Errorf("provider %s does not match snapshot", name)
		}
	}
	return nil
}

func stageRules(currentDir, sourceDir string, names []string) (string, error) {
	parent := filepath.Dir(currentDir)
	if err := os.MkdirAll(parent, 0700); err != nil {
		return "", err
	}
	staging, err := os.MkdirTemp(parent, ".autodetect-rules-restore-")
	if err != nil {
		return "", err
	}
	newDir := filepath.Join(staging, "new")
	if err := os.Mkdir(newDir, 0700); err != nil {
		os.RemoveAll(staging)
		return "", err
	}
	for _, name := range names {
		if err := copyRegular(filepath.Join(sourceDir, name), filepath.Join(newDir, name)); err != nil {
			os.RemoveAll(staging)
			return "", err
		}
	}
	if err := matchRuleOwnership(newDir, currentDir); err != nil {
		os.RemoveAll(staging)
		return "", err
	}
	return staging, nil
}

func requireRegular(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("not a regular file: %s", path)
	}
	return nil
}

func copyRegular(src, dst string) error {
	if err := requireRegular(src); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}
