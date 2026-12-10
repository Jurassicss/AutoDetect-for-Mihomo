package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"autodetect/internal/api"
	"autodetect/internal/classifier"
	"autodetect/internal/config"
	"autodetect/internal/detector"
	"autodetect/internal/dns"
	"autodetect/internal/filters"
	"autodetect/internal/geoip"
	"autodetect/internal/probe"
	"autodetect/internal/rules"
	"autodetect/internal/sshservers"
	"autodetect/internal/storage"
	"autodetect/internal/subscription"
	"autodetect/internal/tui"
	"autodetect/internal/verification"
	"github.com/jackc/pgx/v5/pgxpool"
)

const version = "0.1.0-dev"

var ruleRebuildMu sync.Mutex
var filterApplyMu sync.Mutex

func main() {
	if err := run(); err != nil {
		slog.Error("command failed", "error", err)
		os.Exit(1)
	}
}
func run() error {
	path := flag.String("config", "config.yaml", "YAML configuration file")
	flag.Parse()
	args := flag.Args()
	command := "tui"
	if len(args) > 0 {
		command = args[0]
	}
	if command == "version" {
		fmt.Println(version)
		return nil
	}
	c, err := config.Load(*path)
	if err != nil {
		return err
	}
	switch command {
	case "serve":
		return serve(c)
	case "status":
		return cliStatus(c)
	case "tui":
		return tui.Run("http://"+c.AdminListen, token(c.AdminTokenEnv))
	case "probe":
		return runProbe(c)
	case "backup":
		return runBackup(c, *path, args[1:])
	case "restore":
		return runRestore(c, args[1:])
	case "check", "config", "rules", "xui", "domains", "filters", "foreign":
		return runCLICommand(c, args)
	default:
		return fmt.Errorf("command %q is not implemented", command)
	}
}
func token(env string) string { return os.Getenv(env) }
func serve(c config.Config) error {
	if token(c.DoHTokenEnv) == "" || token(c.AdminTokenEnv) == "" {
		return errors.New("DoH and admin tokens must be set in environment")
	}
	host, _, e := net.SplitHostPort(c.AdminListen)
	if e != nil {
		return e
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return errors.New("admin_listen must be a loopback address")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var geo *geoip.Reader
	var err error
	if c.GeoIPDBPath != "" {
		geo, err = geoip.Open(c.GeoIPDBPath)
		if err != nil {
			return fmt.Errorf("geoip database: %w", err)
		}
		defer geo.Close()
	}
	matcher, err := filters.New(c.Filters, geo)
	if err != nil {
		return err
	}
	var matcherRef atomic.Pointer[filters.Matcher]
	matcherRef.Store(matcher)
	var db *pgxpool.Pool
	if c.DatabaseURL != "" {
		db, err = pgxpool.New(ctx, c.DatabaseURL)
		if err != nil {
			return err
		}
		defer db.Close()
		pingCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		if err = db.Ping(pingCtx); err != nil {
			slog.Warn("database unavailable; DNS and cached rules remain online", "error", err)
		}
		cancel()
	}
	filterStore := storage.FromPool(db)
	if filterStore != nil {
		settingsCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		if err := filterStore.EnsureFilters(settingsCtx, c.Filters); err == nil {
			if persisted, err := filterStore.GetFilters(settingsCtx); err == nil {
				if updated, err := filters.New(persisted, geo); err == nil {
					matcherRef.Store(updated)
				}
			}
		} else {
			slog.Warn("filter settings unavailable; using YAML defaults", "error", err)
		}
		cancel()
	}
	observations := make(chan dns.Observation, 4096)
	if db != nil {
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case o := <-observations:
					writeObservation(ctx, db, o, matcherRef.Load())
				}
			}
		}()
	}
	store := rules.NewStore(c.RulesDir)
	if err = store.Load(); errors.Is(err, os.ErrNotExist) {
		empty, e := rules.Build(nil, nil, "")
		if e != nil {
			return e
		}
		if err = store.Publish(empty); err != nil {
			return err
		}
	} else if err != nil {
		return fmt.Errorf("saved rules: %w", err)
	}
	if db != nil {
		if err := rebuildRules(ctx, db, store, &matcherRef, c.Verification.Enabled); err != nil {
			slog.Warn("using saved rules until database rebuild succeeds", "error", err)
		}
		go func() {
			ticker := time.NewTicker(5 * time.Minute)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					if err := rebuildRules(ctx, db, store, &matcherRef, c.Verification.Enabled); err != nil {
						slog.Warn("periodic rule rebuild failed", "error", err)
					}
				}
			}
		}()
		go func() {
			// Delete at most 10,000 expired checks per hour, in small batches.
			cleanup := func() {
				repo := storage.FromPool(db)
				cutoff := time.Now().Add(-30 * 24 * time.Hour)
				for i := 0; i < 10; i++ {
					batchCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
					deleted, err := repo.DeleteOldChecks(batchCtx, cutoff, 1000)
					cancel()
					if err != nil {
						slog.Warn("old check cleanup failed", "error", err)
						return
					}
					if deleted < 1000 {
						break
					}
				}
				if c.Verification.Enabled {
					batchCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
					_, err := db.Exec(batchCtx, `DELETE FROM external_measurements WHERE id IN (SELECT id FROM external_measurements WHERE checked_at<$1 ORDER BY checked_at LIMIT 10000)`, cutoff)
					cancel()
					if err != nil {
						slog.Warn("old external measurement cleanup failed", "error", err)
					}
				}
			}
			cleanup()
			ticker := time.NewTicker(time.Hour)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					cleanup()
				}
			}
		}()
	}
	var observationDrops atomic.Uint64
	doh := dns.New(c.Upstreams, token(c.DoHTokenEnv), func(o dns.Observation) {
		select {
		case observations <- o:
		default:
			observationDrops.Add(1)
			slog.Warn("observation queue full")
		}
	})
	public := http.NewServeMux()
	public.Handle("/dns-query", doh)
	public.Handle("/dns-query/", doh)
	public.Handle("/rules/", store)
	var overlay *subscription.Handler
	if c.Subscription.Enabled {
		upstream := token(c.Subscription.UpstreamURLEnv)
		overlayToken := token(c.Subscription.TokenEnv)
		if upstream == "" || overlayToken == "" {
			return errors.New("subscription upstream URL and token must be configured")
		}
		dohURL := ""
		if c.Subscription.EnableDNS {
			if !strings.HasPrefix(c.PublicURL, "https://") {
				return errors.New("subscription DNS requires an HTTPS public_url")
			}
			dohURL = strings.TrimRight(c.PublicURL, "/") + "/dns-query/" + url.PathEscape(token(c.DoHTokenEnv))
		}
		overlay = &subscription.Handler{
			UpstreamURL: upstream, Token: overlayToken,
			Options: subscription.Options{BaseURL: c.PublicURL, ProxyGroup: c.Subscription.ProxyGroup, Interval: c.Subscription.Interval, EnableIPs: c.Subscription.EnableIPs, EnableDNS: c.Subscription.EnableDNS, DoHURL: dohURL},
		}
		public.Handle("/subscription/clash", overlay)
	}
	var probeQueue *probe.MemoryController
	if len(c.ProbeTokens) > 0 {
		tokens := map[string]string{}
		for id, env := range c.ProbeTokens {
			tokens[id] = os.Getenv(env)
		}
		probeQueue, err = probe.NewMemoryController(4096, 15*time.Minute, tokens)
		if err != nil {
			return err
		}
		if db != nil {
			repo := storage.FromPool(db)
			pipeline := classifier.NewPipeline(repo, classifier.Policy{MinConfirmations: 2, MaxAge: 24 * time.Hour})
			probeQueue.SetResultCallback(func(resultCtx context.Context, result probe.Result) error {
				identity := c.ProbeIdentities[result.ProbeID]
				result.Metadata = probe.Metadata{Name: result.ProbeID, Country: identity.Country, Network: identity.Network}
				result.CheckedAt = time.Now().UTC()
				if err := repo.RecordProbeResult(resultCtx, result); err != nil {
					return err
				}
				// With external verification enabled, local Probe results are
				// diagnostic only: a Russian VPS is not a user's ISP.
				if c.Verification.Enabled {
					return nil
				}
				decision, err := pipeline.Add(resultCtx, classifier.ProbeResult{JobID: result.JobID, ProbeID: result.ProbeID, Country: result.Metadata.Country, CheckedAt: result.CheckedAt, Check: result.Check}, time.Now())
				if err != nil {
					return err
				}
				if decision.Status == "blocked" {
					if err := rebuildRules(resultCtx, db, store, &matcherRef, c.Verification.Enabled); err != nil {
						slog.Warn("automatic rule rebuild failed", "error", err)
					}
				}
				return nil
			})
			if !c.Verification.Enabled {
				go runProbeScheduler(ctx, db, probeQueue, c.ProbeTokens, &matcherRef)
			}
		}
		public.Handle("/api/v1/probes/", probe.Handler{Queue: probeQueue, Auth: probeQueue})
	}
	sshManager, sshErr := loadSSHServers(ctx, db, c.Verification.ForeignSSH)
	if sshErr != nil {
		slog.Warn("SSH settings unavailable; local checks continue", "error", sshErr)
		sshManager, _ = sshservers.New(sshservers.Document{Items: []sshservers.Server{}}, nil, nil)
		go recoverSSHServers(ctx, db, c.Verification.ForeignSSH, sshManager)
	}
	if c.Verification.Enabled && db != nil {
		go runVerification(ctx, db, c.Verification, store, &matcherRef, sshManager)
	}
	admin := http.NewServeMux()
	registerSSHServers(admin, sshManager)
	registerDomainDiagnostics(admin, db, store)
	admin.HandleFunc("GET /api/v1/status", func(w http.ResponseWriter, r *http.Request) {
		intake := doh.Stats()
		databaseAlive := false
		if db != nil {
			pingCtx, cancel := context.WithTimeout(r.Context(), time.Second)
			databaseAlive = db.Ping(pingCtx) == nil
			cancel()
		}
		jsonResponse(w, map[string]any{"status": "running", "queue": len(observations), "rules_version": store.Current().Version, "database": databaseAlive, "dns_requests": intake.DNSRequests, "last_dns_request": intake.LastDNSRequest, "dns_observation_drops": intake.DNSObservationDrops + observationDrops.Load()})
	})
	admin.HandleFunc("GET /api/v1/rules", func(w http.ResponseWriter, r *http.Request) {
		v := store.Current()
		if v == nil {
			http.Error(w, "rules unavailable", http.StatusServiceUnavailable)
			return
		}
		jsonResponse(w, map[string]string{
			"version":        v.Version,
			"proxy_domains":  string(v.Domains),
			"direct_domains": string(v.DirectDomains),
			"proxy_ips":      string(v.IPs),
		})
	})
	admin.HandleFunc("GET /api/v1/stats", func(w http.ResponseWriter, r *http.Request) {
		if db == nil {
			http.Error(w, "database unavailable", 503)
			return
		}
		var domains, pending, blocked, geoRestricted, ips, checks int64
		e := db.QueryRow(r.Context(), "SELECT count(*),count(*) FILTER(WHERE status='pending'),count(*) FILTER(WHERE status='blocked'),count(*) FILTER(WHERE status='geo_restricted'),(SELECT count(*) FROM domain_ips),(SELECT count(*) FROM checks) FROM domains").Scan(&domains, &pending, &blocked, &geoRestricted, &ips, &checks)
		if e != nil {
			http.Error(w, "database error", 503)
			return
		}
		var due, measured24h int64
		var lastMeasurement *time.Time
		e = db.QueryRow(r.Context(), `SELECT (SELECT count(*) FROM domains d LEFT JOIN external_verifications v ON v.domain_id=d.id
WHERE d.manual_override IS NULL AND (d.status<>'excluded' OR v.domain_id IS NOT NULL) AND (v.next_check IS NULL OR v.next_check<=now())),
(SELECT count(*) FROM external_measurements WHERE checked_at>=now()-interval '24 hours'),
(SELECT max(checked_at) FROM external_measurements)`).Scan(&due, &measured24h, &lastMeasurement)
		if e != nil {
			http.Error(w, "database error", 503)
			return
		}
		jsonResponse(w, map[string]any{"domains": domains, "pending": pending, "blocked": blocked, "geo_restricted": geoRestricted, "ips": ips, "checks": checks, "verification_due": due, "measurements_24h": measured24h, "last_measurement": lastMeasurement})
	})
	admin.HandleFunc("POST /api/v1/rules/rebuild", func(w http.ResponseWriter, r *http.Request) {
		if db == nil {
			http.Error(w, "database unavailable", 503)
			return
		}
		if err := rebuildRules(r.Context(), db, store, &matcherRef, c.Verification.Enabled); err != nil {
			http.Error(w, "rule generation failed", 500)
			return
		}
		jsonResponse(w, map[string]any{"version": store.Current().Version})
	})
	admin.HandleFunc("POST /api/v1/domains/candidates", func(w http.ResponseWriter, r *http.Request) {
		if db == nil {
			http.Error(w, "database unavailable", http.StatusServiceUnavailable)
			return
		}
		var input struct {
			Domains []string `json:"domains"`
		}
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&input) != nil || len(input.Domains) == 0 || len(input.Domains) > 20 {
			http.Error(w, "provide 1 to 20 public domains", http.StatusBadRequest)
			return
		}
		domains := make(map[string][]net.IP, len(input.Domains))
		matcher := matcherRef.Load()
		for _, raw := range input.Domains {
			domain, err := verification.ValidateDomain(raw)
			if err != nil || matcher.DomainExcluded(domain) {
				http.Error(w, "invalid or excluded domain", http.StatusBadRequest)
				return
			}
			if _, ok := domains[domain]; ok {
				continue
			}
			resolveCtx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
			addresses, err := net.DefaultResolver.LookupIPAddr(resolveCtx, domain)
			cancel()
			if err != nil || len(addresses) == 0 {
				http.Error(w, "candidate DNS resolution failed", http.StatusUnprocessableEntity)
				return
			}
			eligible := false
			for _, address := range addresses {
				if !matcher.IPExcluded(address.IP) {
					eligible = true
				}
				domains[domain] = append(domains[domain], address.IP)
			}
			if !eligible {
				http.Error(w, "candidate IPs are excluded", http.StatusUnprocessableEntity)
				return
			}
		}
		tx, err := db.Begin(r.Context())
		if err != nil {
			http.Error(w, "database unavailable", http.StatusServiceUnavailable)
			return
		}
		defer tx.Rollback(r.Context())
		queued, skipped := 0, 0
		for domain, addresses := range domains {
			var id int64
			var manual *string
			err = tx.QueryRow(r.Context(), `INSERT INTO domains(domain,status,first_seen,last_seen,requests_count) VALUES($1,'pending',now(),now(),0) ON CONFLICT(domain) DO UPDATE SET last_seen=EXCLUDED.last_seen,status=CASE WHEN domains.status='excluded' AND domains.manual_override IS NULL THEN 'pending' ELSE domains.status END RETURNING id,manual_override`, domain).Scan(&id, &manual)
			if err != nil {
				break
			}
			if manual != nil {
				skipped++
				continue
			}
			_, err = tx.Exec(r.Context(), `DELETE FROM domain_ip_current WHERE domain_id=$1`, id)
			if err != nil {
				break
			}
			for _, address := range addresses {
				_, err = tx.Exec(r.Context(), `INSERT INTO domain_ip_current(domain_id,ip,checked_at) VALUES($1,$2,now()) ON CONFLICT(domain_id,ip) DO UPDATE SET checked_at=EXCLUDED.checked_at`, id, address.String())
				if err != nil {
					break
				}
				_, err = tx.Exec(r.Context(), `INSERT INTO domain_ips(domain_id,ip,first_seen,last_seen) VALUES($1,$2,now(),now()) ON CONFLICT(domain_id,ip) DO UPDATE SET last_seen=EXCLUDED.last_seen`, id, address.String())
				if err != nil {
					break
				}
			}
			if err != nil {
				break
			}
			_, err = tx.Exec(r.Context(), `INSERT INTO external_verifications(domain_id,next_check) VALUES($1,now()-interval '1 second') ON CONFLICT(domain_id) DO UPDATE SET next_check=EXCLUDED.next_check`, id)
			if err != nil {
				break
			}
			queued++
		}
		if err == nil {
			err = tx.Commit(r.Context())
		}
		if err != nil {
			http.Error(w, "candidate queue unavailable", http.StatusServiceUnavailable)
			return
		}
		jsonResponse(w, map[string]int{"queued": queued, "skipped_manual": skipped})
	})
	admin.HandleFunc("GET /api/v1/integrations/xui/status", func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(w, map[string]any{"mode": "overlay", "configured": overlay != nil})
	})
	admin.HandleFunc("POST /api/v1/integrations/xui/test", func(w http.ResponseWriter, r *http.Request) {
		if overlay == nil {
			http.Error(w, "overlay not configured", http.StatusServiceUnavailable)
			return
		}
		req := httptest.NewRequest(http.MethodGet, "/subscription/clash?token="+token(c.Subscription.TokenEnv), nil).WithContext(r.Context())
		rec := httptest.NewRecorder()
		overlay.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			http.Error(w, "upstream subscription unavailable or incompatible", http.StatusBadGateway)
			return
		}
		jsonResponse(w, map[string]any{"ok": true, "bytes": rec.Body.Len()})
	})
	admin.Handle("/api/v1/", (&api.API{Store: filterStore, Checker: detector.Checker{Timeout: 5 * time.Second}, Filters: c.Filters, Probes: []any{}, FilterStore: filterStore, OnManualChanged: func(ctx context.Context) error {
		if db == nil {
			return nil
		}
		return rebuildRules(ctx, db, store, &matcherRef, c.Verification.Enabled)
	}, OnFiltersChanged: func(next filters.Config) error {
		filterApplyMu.Lock()
		defer filterApplyMu.Unlock()
		if filterStore != nil {
			readCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
			latest, err := filterStore.GetFilters(readCtx)
			cancel()
			if err != nil {
				return err
			}
			next = latest
		}
		updated, err := filters.New(next, geo)
		if err != nil {
			return err
		}
		matcherRef.Store(updated)
		if db != nil {
			return rebuildRules(ctx, db, store, &matcherRef, c.Verification.Enabled)
		}
		return nil
	}}).Handler())
	admin.HandleFunc("POST /api/v1/probes/enqueue", func(w http.ResponseWriter, r *http.Request) {
		if probeQueue == nil {
			http.Error(w, "probes not configured", 503)
			return
		}
		var job probe.Job
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&job); err != nil {
			http.Error(w, "invalid job", 400)
			return
		}
		if err := probeQueue.Enqueue(job); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		jsonResponse(w, job)
	})
	admin.HandleFunc("GET /api/v1/probes/results/{id}", func(w http.ResponseWriter, r *http.Request) {
		if probeQueue == nil {
			http.Error(w, "probes not configured", 503)
			return
		}
		result, ok := probeQueue.TakeResult(r.PathValue("id"))
		if !ok {
			http.Error(w, "result not ready", 404)
			return
		}
		jsonResponse(w, result)
	})
	adminLimiter := &requestLimiter{rate: 20, burst: 40}
	protected := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		want := "Bearer " + token(c.AdminTokenEnv)
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte(want)) != 1 {
			http.Error(w, "unauthorized", 401)
			return
		}
		if !adminLimiter.allow(time.Now()) {
			w.Header().Set("Retry-After", "1")
			http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
			return
		}
		admin.ServeHTTP(w, r)
	})
	pubServer := &http.Server{Addr: c.Listen, Handler: public, ReadHeaderTimeout: 5 * time.Second}
	admServer := &http.Server{Addr: c.AdminListen, Handler: protected, ReadHeaderTimeout: 5 * time.Second}
	errs := make(chan error, 2)
	go func() {
		if c.TLSCert != "" && c.TLSKey != "" {
			errs <- pubServer.ListenAndServeTLS(c.TLSCert, c.TLSKey)
		} else {
			errs <- pubServer.ListenAndServe()
		}
	}()
	go func() { errs <- admServer.ListenAndServe() }()
	slog.Info("AutoDetect started", "public", c.Listen, "admin", c.AdminListen)
	select {
	case <-ctx.Done():
	case err = <-errs:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = pubServer.Shutdown(shutdownCtx)
	_ = admServer.Shutdown(shutdownCtx)
	return nil
}
func writeObservation(ctx context.Context, db *pgxpool.Pool, o dns.Observation, matcher *filters.Matcher) {
	d := strings.ToLower(strings.TrimSuffix(o.Domain, "."))
	if d == "" {
		return
	}
	var id int64
	err := db.QueryRow(ctx, "INSERT INTO domains(domain,status,first_seen,last_seen,requests_count) VALUES($1,'pending',now(),now(),1) ON CONFLICT(domain) DO UPDATE SET last_seen=now(),requests_count=domains.requests_count+1 RETURNING id", d).Scan(&id)
	if err != nil {
		slog.Warn("observation write failed", "error", err)
		return
	}
	if matcher.DomainExcluded(d) {
		_, _ = db.Exec(ctx, "UPDATE domains SET status='excluded' WHERE id=$1 AND manual_override IS NULL AND status='pending'", id)
	}
	eligibleIP := false
	for _, ip := range o.IPs {
		parsed := net.ParseIP(ip)
		if parsed != nil && !matcher.IPExcluded(parsed) {
			eligibleIP = true
		}
		_, err = db.Exec(ctx, "INSERT INTO domain_ips(domain_id,ip,first_seen,last_seen) VALUES($1,$2,now(),now()) ON CONFLICT(domain_id,ip) DO UPDATE SET last_seen=now()", id, ip)
		if err != nil {
			slog.Warn("IP write failed", "error", err)
		}
	}
	if eligibleIP && !matcher.DomainExcluded(d) {
		_, _ = db.Exec(ctx, `UPDATE domains SET status='pending',next_check=NULL WHERE id=$1 AND status='excluded' AND manual_override IS NULL`, id)
	}
}
func runProbeScheduler(ctx context.Context, db *pgxpool.Pool, queue *probe.MemoryController, probeTokens map[string]string, matcherRef *atomic.Pointer[filters.Matcher]) {
	check := func() {
		queryCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		rows, err := db.Query(queryCtx, `SELECT id,domain FROM domains WHERE manual_override IS NULL AND status<>'excluded' AND (next_check IS NULL OR next_check<=now()) ORDER BY last_seen DESC LIMIT 20`)
		if err != nil {
			slog.Warn("probe scheduler query failed", "error", err)
			return
		}
		type due struct {
			id     int64
			domain string
		}
		var pending []due
		for rows.Next() {
			var d due
			if err := rows.Scan(&d.id, &d.domain); err == nil {
				pending = append(pending, d)
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			slog.Warn("probe scheduler read failed", "error", err)
			return
		}
		for _, d := range pending {
			matcher := matcherRef.Load()
			if matcher.DomainExcluded(d.domain) {
				continue
			}
			allExcluded, err := allIPsExcluded(queryCtx, db, d.id, matcher)
			if err != nil {
				slog.Warn("probe scheduler IP filter failed", "error", err)
				continue
			}
			if allExcluded {
				_, _ = db.Exec(queryCtx, `UPDATE domains SET status='excluded',next_check=now()+interval '24 hours' WHERE id=$1 AND manual_override IS NULL`, d.id)
				continue
			}
			var claimed int64
			err = db.QueryRow(queryCtx, `UPDATE domains SET next_check=now()+interval '30 minutes' WHERE id=$1 AND manual_override IS NULL AND (next_check IS NULL OR next_check<=now()) RETURNING id`, d.id).Scan(&claimed)
			if err != nil {
				continue
			}
			enqueued := 0
			for probeID := range probeTokens {
				idBytes := make([]byte, 16)
				if _, err := rand.Read(idBytes); err != nil {
					break
				}
				if err := queue.Enqueue(probe.Job{ID: hex.EncodeToString(idBytes), Domain: d.domain, TargetProbeID: probeID}); err != nil {
					slog.Warn("probe queue full or unavailable", "error", err)
					break
				}
				enqueued++
			}
			if enqueued == 0 {
				_, _ = db.Exec(queryCtx, `UPDATE domains SET next_check=NULL WHERE id=$1`, d.id)
			}
		}
	}
	check()
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			check()
		}
	}
}
func allIPsExcluded(ctx context.Context, db *pgxpool.Pool, domainID int64, matcher *filters.Matcher) (bool, error) {
	rows, err := db.Query(ctx, `SELECT host(ip) FROM domain_ip_current WHERE domain_id=$1
UNION ALL SELECT host(ip) FROM domain_ips WHERE domain_id=$1
AND NOT EXISTS (SELECT 1 FROM domain_ip_current WHERE domain_id=$1)`, domainID)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	found := false
	for rows.Next() {
		var value string
		if err := rows.Scan(&value); err != nil {
			return false, err
		}
		ip := net.ParseIP(value)
		if ip == nil {
			return false, fmt.Errorf("invalid stored IP")
		}
		found = true
		if !matcher.IPExcluded(ip) {
			return false, nil
		}
	}
	return found, rows.Err()
}
func rebuildRules(ctx context.Context, db *pgxpool.Pool, store *rules.Store, matcherRef *atomic.Pointer[filters.Matcher], verifiedOnly bool) error {
	ruleRebuildMu.Lock()
	defer ruleRebuildMu.Unlock()
	matcher := matcherRef.Load()
	query := `SELECT id,domain,manual_override FROM domains WHERE manual_override='proxy' OR (status IN ('blocked','geo_restricted') AND confidence>=0.8 AND manual_override IS NULL) ORDER BY domain`
	if verifiedOnly {
		query = `SELECT d.id,d.domain,d.manual_override FROM domains d WHERE d.manual_override='proxy' OR (d.status IN ('blocked','geo_restricted') AND d.confidence>=0.8 AND d.manual_override IS NULL AND EXISTS (SELECT 1 FROM external_verifications v WHERE v.domain_id=d.id AND v.confirmed_verdict IN ('blocked','geo_restricted','legacy'))) ORDER BY d.domain`
	}
	rows, err := db.Query(ctx, query)
	if err != nil {
		return err
	}
	defer rows.Close()
	var domains []string
	type candidate struct {
		id     int64
		domain string
		manual *string
	}
	var candidates []candidate
	for rows.Next() {
		var v candidate
		if err := rows.Scan(&v.id, &v.domain, &v.manual); err != nil {
			return err
		}
		candidates = append(candidates, v)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	rows.Close()
	for _, v := range candidates {
		if v.manual != nil && *v.manual == "proxy" {
			domains = append(domains, v.domain)
			continue
		}
		if matcher != nil && matcher.DomainExcluded(v.domain) {
			continue
		}
		if matcher != nil {
			excluded, err := allIPsExcluded(ctx, db, v.id, matcher)
			if err != nil {
				return err
			}
			if excluded {
				continue
			}
		}
		domains = append(domains, v.domain)
	}
	directRows, err := db.Query(ctx, `SELECT domain FROM domains WHERE manual_override='direct' ORDER BY domain`)
	if err != nil {
		return err
	}
	var direct []string
	for directRows.Next() {
		var domain string
		if err := directRows.Scan(&domain); err != nil {
			directRows.Close()
			return err
		}
		direct = append(direct, domain)
	}
	err = directRows.Err()
	directRows.Close()
	if err != nil {
		return err
	}
	snapshot, err := rules.BuildWithDirect(domains, nil, direct, "")
	if err != nil {
		return err
	}
	if current := store.Current(); current != nil && current.Checksum == snapshot.Checksum {
		return nil
	}
	if err := store.Publish(snapshot); err != nil {
		return err
	}
	_, err = db.Exec(ctx, `INSERT INTO rule_versions(version,checksum,domains_count,ips_count) VALUES($1,$2,$3,0) ON CONFLICT(version) DO NOTHING`, snapshot.Version, snapshot.Checksum, len(domains))
	return err
}
func jsonResponse(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
func cliStatus(c config.Config) error {
	u := "http://" + c.AdminListen + "/api/v1/status"
	req, _ := http.NewRequest("GET", u, nil)
	req.Header.Set("Authorization", "Bearer "+token(c.AdminTokenEnv))
	client := http.Client{Timeout: 3 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("status: %s", resp.Status)
	}
	var v any
	if err := json.NewDecoder(resp.Body).Decode(&v); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(v, "", "  ")
	fmt.Println(string(b))
	return nil
}
func runProbe(c config.Config) error {
	p := c.Probe
	if p.ControllerURL == "" || p.ID == "" || p.TokenEnv == "" {
		return errors.New("probe controller_url, id and token_env are required")
	}
	client, err := probe.NewClient(probe.Config{ControllerURL: p.ControllerURL, ProbeID: p.ID, Token: os.Getenv(p.TokenEnv), Metadata: probe.Metadata{Name: p.Name, Country: p.Country, Network: p.Network}}, detector.Checker{Timeout: 10 * time.Second})
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	err = client.Run(ctx)
	if errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}
