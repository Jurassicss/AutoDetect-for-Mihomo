package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"autodetect/internal/config"
	"autodetect/internal/filters"
	"autodetect/internal/rules"
	"gopkg.in/yaml.v3"
)

func runCLICommand(c config.Config, args []string) error {
	if len(args) == 0 {
		return errors.New("command required")
	}
	switch args[0] {
	case "foreign":
		if len(args) == 2 && args[1] == "list" {
			return apiPrint(c, http.MethodGet, "/api/v1/ssh-servers", nil)
		}
		if (len(args) != 3 && len(args) != 4) || args[1] != "check" {
			return errors.New("usage: autodetect foreign list | check DOMAIN [SERVER_ID]")
		}
		id := "primary"
		if len(args) == 4 {
			id = args[3]
		}
		return apiPrint(c, http.MethodPost, "/api/v1/ssh-servers/"+url.PathEscape(id)+"/test", map[string]string{"domain": args[2]})
	case "check":
		if len(args) != 2 {
			return errors.New("usage: autodetect check DOMAIN")
		}
		return apiPrint(c, http.MethodPost, "/api/v1/domains/check", map[string]string{"domain": args[1]})
	case "config":
		b, e := json.MarshalIndent(redactedConfig(c), "", "  ")
		if e == nil {
			fmt.Println(string(b))
		}
		return e
	case "rules":
		if len(args) < 2 {
			return errors.New("usage: autodetect rules rebuild|export")
		}
		return runRulesCLI(c, args[1:])
	case "domains":
		return runDomainsCLI(c, args[1:])
	case "filters":
		return runFiltersCLI(c, args[1:])
	case "xui":
		if len(args) != 2 || args[1] != "test" {
			return errors.New("usage: autodetect xui test")
		}
		return testXUI(c)
	default:
		return fmt.Errorf("command %q is not implemented", args[0])
	}
}
func redactedConfig(c config.Config) config.Config {
	if c.DatabaseURL != "" {
		if i := strings.Index(c.DatabaseURL, "@"); i >= 0 {
			if j := strings.Index(c.DatabaseURL, "://"); j >= 0 {
				c.DatabaseURL = c.DatabaseURL[:j+3] + "[REDACTED]@" + c.DatabaseURL[i+1:]
			}
		}
	}
	c.ProbeTokens = nil
	return c
}
func runRulesCLI(c config.Config, args []string) error {
	store := rules.NewStore(c.RulesDir)
	if e := store.Load(); e != nil {
		return fmt.Errorf("load saved rules: %w", e)
	}
	switch args[0] {
	case "export":
		v := store.Current()
		fmt.Printf("version: %s\n", v.Version)
		fmt.Print("--- proxy domains ---\n", string(v.Domains), "--- direct domains ---\n", string(v.DirectDomains), "--- proxy ips ---\n", string(v.IPs))
		return nil
	case "rebuild":
		return apiPrint(c, http.MethodPost, "/api/v1/rules/rebuild", nil)
	default:
		return fmt.Errorf("unknown rules command %q", args[0])
	}
}
func testXUI(c config.Config) error {
	return apiPrint(c, http.MethodPost, "/api/v1/integrations/xui/test", nil)
}
func runDomainsCLI(c config.Config, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: autodetect domains list [status] [offset] | add DOMAIN [DOMAIN...] | show DOMAIN | proxy DOMAIN | direct DOMAIN")
	}
	switch args[0] {
	case "explain":
		if len(args) != 2 {
			return errors.New("usage: autodetect domains explain DOMAIN")
		}
		return apiPrint(c, http.MethodGet, "/api/v1/domain-diagnostics/"+url.PathEscape(args[1]), nil)
	case "add":
		if len(args) < 2 || len(args) > 21 {
			return errors.New("usage: autodetect domains add DOMAIN [DOMAIN...] (up to 20)")
		}
		return apiPrint(c, http.MethodPost, "/api/v1/domains/candidates", map[string]any{"domains": args[1:]})
	case "list":
		if len(args) > 3 {
			return errors.New("usage: autodetect domains list [status] [offset]")
		}
		path := "/api/v1/domains?limit=100"
		if len(args) >= 2 {
			path += "&status=" + url.QueryEscape(args[1])
		}
		if len(args) == 3 {
			offset, err := strconv.Atoi(args[2])
			if err != nil || offset < 0 {
				return errors.New("offset must be nonnegative")
			}
			path += "&offset=" + strconv.Itoa(offset)
		}
		return apiPrint(c, http.MethodGet, path, nil)
	case "show", "proxy", "direct":
		if len(args) != 2 || args[1] == "" {
			return errors.New("domain required")
		}
		path := "/api/v1/domains/" + url.PathEscape(args[1])
		if args[0] == "show" {
			return apiPrint(c, http.MethodGet, path, nil)
		}
		return apiPrint(c, http.MethodPatch, path, map[string]string{"status": "manual_" + args[0]})
	default:
		return errors.New("usage: autodetect domains list [status] [offset] | add DOMAIN [DOMAIN...] | show DOMAIN | proxy DOMAIN | direct DOMAIN")
	}
}
func runFiltersCLI(c config.Config, args []string) error {
	if len(args) == 1 && args[0] == "show" {
		return apiPrint(c, http.MethodGet, "/api/v1/filters", nil)
	}
	if len(args) == 2 && args[0] == "set" {
		data, err := os.ReadFile(args[1])
		if err != nil {
			return err
		}
		var root map[string]any
		if err = yaml.Unmarshal(data, &root); err != nil {
			return err
		}
		if _, exclude := root["exclude"]; !exclude {
			if _, include := root["include"]; !include {
				return errors.New("filter file must contain exclude and/or include at the top level")
			}
		}
		var cfg filters.Config
		decoder := yaml.NewDecoder(bytes.NewReader(data))
		decoder.KnownFields(true)
		if err = decoder.Decode(&cfg); err != nil {
			return err
		}
		return apiPrint(c, http.MethodPut, "/api/v1/filters", cfg)
	}
	return errors.New("usage: autodetect filters show | set FILE.yaml")
}
func apiPrint(c config.Config, method, path string, body any) error {
	var result any
	if err := apiRequest(c, method, path, body, &result); err != nil {
		return err
	}
	output, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(output))
	return nil
}
func apiRequest(c config.Config, method, path string, body any, result any) error {
	var rd *bytes.Reader
	if body == nil {
		rd = bytes.NewReader(nil)
	} else {
		b, e := json.Marshal(body)
		if e != nil {
			return e
		}
		rd = bytes.NewReader(b)
	}
	req, e := http.NewRequest(method, "http://"+c.AdminListen+path, rd)
	if e != nil {
		return e
	}
	req.Header.Set("Authorization", "Bearer "+token(c.AdminTokenEnv))
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	client := http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, e := client.Do(req)
	if e != nil {
		return e
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("admin API returned %s", resp.Status)
	}
	if result != nil {
		return json.NewDecoder(resp.Body).Decode(result)
	}
	return nil
}
