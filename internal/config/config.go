package config

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"autodetect/internal/filters"
	"autodetect/internal/verification"
	"gopkg.in/yaml.v3"
)

type Config struct {
	PublicURL       string                   `yaml:"public_url"`
	Listen          string                   `yaml:"listen"`
	AdminListen     string                   `yaml:"admin_listen"`
	DatabaseURL     string                   `yaml:"database_url"`
	Upstreams       []string                 `yaml:"upstreams"`
	DoHTokenEnv     string                   `yaml:"doh_token_env"`
	AdminTokenEnv   string                   `yaml:"admin_token_env"`
	TLSCert         string                   `yaml:"tls_cert"`
	TLSKey          string                   `yaml:"tls_key"`
	GeoIPDBPath     string                   `yaml:"geoip_db_path"`
	RulesDir        string                   `yaml:"rules_dir"`
	Filters         filters.Config           `yaml:"filters"`
	ProbeTokens     map[string]string        `yaml:"probe_token_envs"`
	ProbeIdentities map[string]ProbeIdentity `yaml:"probe_identities"`
	Probe           ProbeConfig              `yaml:"probe"`
	Verification    VerificationConfig       `yaml:"verification"`
	Subscription    SubscriptionConfig       `yaml:"subscription"`
}

// VerificationConfig controls local checks and optional SSH corroboration.
// The intervals are separate from the legacy Probe schedule.
type VerificationConfig struct {
	Enabled                     bool             `yaml:"enabled"`
	LocalRUCheck                bool             `yaml:"local_ru_check"` // Legacy compatibility; checks are always local.
	RecheckIntervalSeconds      int              `yaml:"recheck_interval_seconds"`
	CandidateIntervalSeconds    int              `yaml:"candidate_interval_seconds"`
	ConfirmationIntervalSeconds int              `yaml:"confirmation_interval_seconds"`
	ErrorIntervalSeconds        int              `yaml:"error_interval_seconds"`
	MinimumSpacingSeconds       int              `yaml:"minimum_spacing_seconds"`
	ForeignSSH                  ForeignSSHConfig `yaml:"foreign_ssh"`
}

type ForeignSSHConfig struct {
	Enabled        bool   `yaml:"enabled" json:"enabled"`
	Host           string `yaml:"host" json:"host"`
	Port           int    `yaml:"port" json:"port"`
	User           string `yaml:"user" json:"user"`
	KeyPath        string `yaml:"key_path" json:"key_path"`
	KnownHostsPath string `yaml:"known_hosts_path" json:"known_hosts_path"`
	TimeoutSeconds int    `yaml:"timeout_seconds" json:"timeout_seconds"`
}

var sshUser = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_-]*$`)

func (v VerificationConfig) RecheckInterval() time.Duration {
	return time.Duration(v.RecheckIntervalSeconds) * time.Second
}
func (v VerificationConfig) CandidateInterval() time.Duration {
	return time.Duration(v.CandidateIntervalSeconds) * time.Second
}
func (v VerificationConfig) ConfirmationInterval() time.Duration {
	return time.Duration(v.ConfirmationIntervalSeconds) * time.Second
}
func (v VerificationConfig) ErrorInterval() time.Duration {
	return time.Duration(v.ErrorIntervalSeconds) * time.Second
}
func (v VerificationConfig) MinimumSpacing() time.Duration {
	return time.Duration(v.MinimumSpacingSeconds) * time.Second
}

type SubscriptionConfig struct {
	Enabled        bool   `yaml:"enabled"`
	UpstreamURLEnv string `yaml:"upstream_url_env"`
	TokenEnv       string `yaml:"token_env"`
	ProxyGroup     string `yaml:"proxy_group"`
	Interval       int    `yaml:"provider_interval"`
	EnableIPs      bool   `yaml:"enable_ip_rules"`
	EnableDNS      bool   `yaml:"enable_dns"`
}
type ProbeIdentity struct {
	Country string `yaml:"country"`
	Network string `yaml:"network"`
}
type ProbeConfig struct {
	ControllerURL string `yaml:"controller_url"`
	ID            string `yaml:"id"`
	TokenEnv      string `yaml:"token_env"`
	Name          string `yaml:"name"`
	Country       string `yaml:"country"`
	Network       string `yaml:"network"`
}

func Load(path string) (Config, error) {
	c := Config{Listen: "127.0.0.1:8080", AdminListen: "127.0.0.1:8081", Upstreams: []string{"1.1.1.1:53", "8.8.8.8:53"}, DoHTokenEnv: "AUTODETECT_DOH_TOKEN", AdminTokenEnv: "AUTODETECT_ADMIN_TOKEN", RulesDir: "./data/rules"}
	b, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	if err = yaml.Unmarshal(b, &c); err != nil {
		return c, err
	}
	c.DatabaseURL = os.ExpandEnv(c.DatabaseURL)
	if len(c.Upstreams) == 0 {
		return c, errors.New("at least one upstream required")
	}
	if c.Filters.Exclude.Countries == nil {
		c.Filters.Exclude.Countries = []string{"RU"}
	}
	if c.Verification.RecheckIntervalSeconds == 0 {
		c.Verification.RecheckIntervalSeconds = 86400
	}
	if c.Verification.CandidateIntervalSeconds == 0 {
		c.Verification.CandidateIntervalSeconds = 2
	}
	if c.Verification.ConfirmationIntervalSeconds == 0 {
		c.Verification.ConfirmationIntervalSeconds = 2
	}
	if c.Verification.ErrorIntervalSeconds == 0 {
		c.Verification.ErrorIntervalSeconds = 60
	}
	if c.Verification.MinimumSpacingSeconds == 0 {
		c.Verification.MinimumSpacingSeconds = 2
	}
	if c.Verification.RecheckIntervalSeconds < 600 || c.Verification.CandidateIntervalSeconds < 1 || c.Verification.ConfirmationIntervalSeconds < 1 || c.Verification.ErrorIntervalSeconds < 5 || c.Verification.MinimumSpacingSeconds < 1 {
		return c, errors.New("verification intervals are too short")
	}
	if c.Verification.RecheckIntervalSeconds > 365*86400 || c.Verification.CandidateIntervalSeconds > 12*3600 || c.Verification.ConfirmationIntervalSeconds > 12*3600 || c.Verification.ErrorIntervalSeconds > 365*86400 || c.Verification.MinimumSpacingSeconds > 86400 {
		return c, errors.New("verification intervals are too long")
	}
	if c.Verification.ForeignSSH.Enabled {
		c.Verification.ForeignSSH, err = NormalizeForeignSSH(c.Verification.ForeignSSH)
		if err != nil {
			return c, err
		}
	}
	return c, nil
}

// NormalizeForeignSSH validates both enabled and disabled editable entries.
func NormalizeForeignSSH(f ForeignSSHConfig) (ForeignSSHConfig, error) {
	if f.Port == 0 {
		f.Port = 22
	}
	if f.TimeoutSeconds == 0 {
		f.TimeoutSeconds = 3
	}
	if f.Port < 1 || f.Port > 65535 || f.TimeoutSeconds < 1 || f.TimeoutSeconds > 10 || !sshUser.MatchString(f.User) || !filepath.IsAbs(f.KeyPath) || !filepath.IsAbs(f.KnownHostsPath) || len(f.KeyPath) > 1024 || len(f.KnownHostsPath) > 1024 || strings.ContainsAny(f.KeyPath+f.KnownHostsPath, "\r\n\x00") {
		return f, errors.New("invalid foreign SSH configuration")
	}
	if net.ParseIP(f.Host) == nil {
		name, err := verification.ValidateDomain(f.Host)
		if err != nil {
			return f, errors.New("invalid foreign SSH host")
		}
		f.Host = name
	}
	return f, nil
}
