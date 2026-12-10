// Package storage provides PostgreSQL persistence for AutoDetect.
package storage

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"autodetect/internal/classifier"
	"autodetect/internal/probe"
	"autodetect/internal/verification"
	"encoding/json"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Store struct{ pool *pgxpool.Pool }

func FromPool(pool *pgxpool.Pool) *Store {
	if pool == nil {
		return nil
	}
	return &Store{pool: pool}
}
func Open(ctx context.Context, dsn string) (*Store, error) {
	c, e := pgxpool.New(ctx, dsn)
	if e != nil {
		return nil, e
	}
	if e = c.Ping(ctx); e != nil {
		c.Close()
		return nil, e
	}
	return &Store{c}, nil
}
func (s *Store) Close() {
	if s != nil && s.pool != nil {
		s.pool.Close()
	}
}
func (s *Store) Pool() *pgxpool.Pool { return s.pool }

// Observe deduplicates DNS observations, increments request counts once per domain observation,
// and upserts each valid resolved IP independently.
func (s *Store) Observe(ctx context.Context, domain string, ips []net.IP) error {
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if domain == "" {
		return fmt.Errorf("empty domain")
	}
	tx, e := s.pool.Begin(ctx)
	if e != nil {
		return e
	}
	defer tx.Rollback(ctx)
	var id int64
	e = tx.QueryRow(ctx, `INSERT INTO domains(domain) VALUES($1) ON CONFLICT(domain) DO UPDATE SET last_seen=now(),requests_count=domains.requests_count+1 RETURNING id`, domain).Scan(&id)
	if e != nil {
		return e
	}
	for _, ip := range ips {
		if ip == nil {
			continue
		}
		if ip4 := ip.To4(); ip4 != nil {
			ip = ip4
		}
		if _, e = tx.Exec(ctx, `INSERT INTO domain_ips(domain_id,ip) VALUES($1,$2::inet) ON CONFLICT(domain_id,ip) DO UPDATE SET last_seen=now()`, id, ip.String()); e != nil {
			return e
		}
	}
	return tx.Commit(ctx)
}

type Stats struct{ Domains, Pending, Blocked, GeoRestricted, IPs, Checks int64 }

func (s *Store) Stats(ctx context.Context) (Stats, error) {
	var v Stats
	e := s.pool.QueryRow(ctx, `SELECT count(*),count(*) FILTER(WHERE status='pending'),count(*) FILTER(WHERE status='blocked'),count(*) FILTER(WHERE status='geo_restricted'),(SELECT count(*) FROM domain_ips),(SELECT count(*) FROM checks) FROM domains`).Scan(&v.Domains, &v.Pending, &v.Blocked, &v.GeoRestricted, &v.IPs, &v.Checks)
	return v, e
}

type Domain struct {
	Reason              string `json:"Reason,omitempty"`
	ID                  int64
	Name, Status        string
	Confidence          float64
	FirstSeen, LastSeen time.Time
	LastChecked         *time.Time
	Requests            int64
}

const domainSelect = `SELECT d.id,d.domain,d.status,d.confidence,d.first_seen,d.last_seen,d.last_checked,d.requests_count,
COALESCE(v.verdict,''),COALESCE(v.streak,0),COALESCE(v.last_error,''),COALESCE(m.evidence,'[]'::jsonb)
FROM domains d LEFT JOIN external_verifications v ON v.domain_id=d.id
LEFT JOIN LATERAL (SELECT evidence FROM external_measurements WHERE domain_id=d.id ORDER BY id DESC LIMIT 1) m ON true`

func scanDomain(rows interface{ Scan(...any) error }) (Domain, error) {
	var d Domain
	var verdict, lastError string
	var streak int
	var evidenceJSON []byte
	err := rows.Scan(&d.ID, &d.Name, &d.Status, &d.Confidence, &d.FirstSeen, &d.LastSeen, &d.LastChecked, &d.Requests, &verdict, &streak, &lastError, &evidenceJSON)
	if err == nil {
		d.Reason = domainReason(d.Status, verdict, streak, lastError, evidenceJSON)
	}
	return d, err
}
func domainReason(status, verdict string, streak int, lastError string, raw []byte) string {
	var evidence []verification.Evidence
	_ = json.Unmarshal(raw, &evidence)
	return verification.DomainReason(status, verdict, streak, lastError, evidence)
}

func (s *Store) ListDomains(ctx context.Context, limit, offset int) ([]Domain, error) {
	if limit < 1 || limit > 500 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}
	rows, e := s.pool.Query(ctx, domainSelect+` ORDER BY d.last_seen DESC LIMIT $1 OFFSET $2`, limit, offset)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []Domain{}
	for rows.Next() {
		d, e := scanDomain(rows)
		if e != nil {
			return nil, e
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// SearchDomains returns a filtered page and the total matching domain count.
// Search is a case-insensitive substring match; an empty search or status is ignored.
func (s *Store) SearchDomains(ctx context.Context, search, status string, limit, offset int) ([]Domain, int64, error) {
	if limit < 1 || limit > 500 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}
	search = strings.TrimSpace(search)
	var total int64
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM domains WHERE ($1 = '' OR strpos(lower(domain), lower($1)) > 0) AND ($2 = '' OR status = $2)`, search, status).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.pool.Query(ctx, domainSelect+` WHERE ($1 = '' OR strpos(lower(d.domain), lower($1)) > 0) AND ($2 = '' OR d.status = $2) ORDER BY d.last_seen DESC LIMIT $3 OFFSET $4`, search, status, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []Domain{}
	for rows.Next() {
		d, err := scanDomain(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, d)
	}
	return out, total, rows.Err()
}

func (s *Store) GetDomain(ctx context.Context, name string) (Domain, error) {
	var d Domain
	row := s.pool.QueryRow(ctx, domainSelect+` WHERE d.domain=$1`, strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), ".")))
	var verdict, lastError string
	var streak int
	var evidenceJSON []byte
	e := row.Scan(&d.ID, &d.Name, &d.Status, &d.Confidence, &d.FirstSeen, &d.LastSeen, &d.LastChecked, &d.Requests, &verdict, &streak, &lastError, &evidenceJSON)
	if e == nil {
		d.Reason = domainReason(d.Status, verdict, streak, lastError, evidenceJSON)
	}
	return d, e
}
func (s *Store) SetStatus(ctx context.Context, domain, status string, confidence float64) error {
	override := ""
	if status == "manual_direct" {
		override = "direct"
	} else if status == "manual_proxy" {
		override = "proxy"
	} else {
		return fmt.Errorf("invalid manual status")
	}
	tag, e := s.pool.Exec(ctx, `UPDATE domains SET status=$2,manual_override=$3,confidence=$4,last_checked=now() WHERE domain=$1`, strings.ToLower(strings.TrimSuffix(domain, ".")), status, override, confidence)
	if e == nil && tag.RowsAffected() == 0 {
		return fmt.Errorf("domain not found")
	}
	return e
}

// ManualOverride reads the administrator's routing decision, if any.
func (s *Store) ManualOverride(ctx context.Context, domain string) (string, error) {
	if s == nil || s.pool == nil {
		return "", fmt.Errorf("storage unavailable")
	}
	var override *string
	err := s.pool.QueryRow(ctx, `SELECT manual_override FROM domains WHERE domain=$1`, strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))).Scan(&override)
	if err != nil {
		return "", err
	}
	if override == nil {
		return "", nil
	}
	return *override, nil
}

// SaveDecision persists automatic classifications only. The WHERE guard makes
// this safe against a manual override arriving after ManualOverride was read.
func (s *Store) SaveDecision(ctx context.Context, domain string, decision classifier.Decision) error {
	if s == nil || s.pool == nil {
		return fmt.Errorf("storage unavailable")
	}
	switch decision.Status {
	case "pending", "available", "blocked", "geo_restricted", "ru_only", "unavailable", "excluded", "uncertain":
	default:
		return fmt.Errorf("invalid automatic status %q", decision.Status)
	}
	if decision.Confidence < 0 || decision.Confidence > 1 {
		return fmt.Errorf("confidence out of range")
	}
	tag, err := s.pool.Exec(ctx, `UPDATE domains SET status=$2,confidence=$3,last_checked=now(),next_check=CASE WHEN $2 IN ('available','blocked','geo_restricted','ru_only','unavailable') THEN now()+interval '24 hours' ELSE next_check END WHERE domain=$1 AND manual_override IS NULL`, strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), ".")), decision.Status, decision.Confidence)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		var exists bool
		err = s.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM domains WHERE domain=$1)`, strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))).Scan(&exists)
		if err != nil {
			return err
		}
		if !exists {
			return fmt.Errorf("domain not found")
		}
	}
	return nil
}

// RecordProbeResult stores probe metadata and one check for the exact domain.
// It never creates parent-domain records or associates results with IP ranges.
func (s *Store) RecordProbeResult(ctx context.Context, result probe.Result) error {
	if s == nil || s.pool == nil {
		return fmt.Errorf("storage unavailable")
	}
	domain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(result.Check.Domain), "."))
	probeID := strings.TrimSpace(result.ProbeID)
	if domain == "" || probeID == "" || result.JobID == "" {
		return fmt.Errorf("job ID, probe ID and domain required")
	}
	if strings.ContainsAny(domain, "/\\:@ \t\r\n") {
		return fmt.Errorf("invalid domain")
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	name := strings.TrimSpace(result.Metadata.Name)
	if name == "" {
		name = probeID
	}
	country := strings.ToUpper(strings.TrimSpace(result.Metadata.Country))
	if country != "" && (len(country) != 2 || country[0] < 'A' || country[0] > 'Z' || country[1] < 'A' || country[1] > 'Z') {
		return fmt.Errorf("invalid probe country")
	}
	_, err = tx.Exec(ctx, `INSERT INTO probes(id,name,country,network,last_seen,enabled) VALUES($1,$2,$3,$4,now(),true) ON CONFLICT(id) DO UPDATE SET name=EXCLUDED.name,country=EXCLUDED.country,network=EXCLUDED.network,last_seen=now()`, probeID, name, country, result.Metadata.Network)
	if err != nil {
		return err
	}
	var domainID int64
	err = tx.QueryRow(ctx, `SELECT id FROM domains WHERE domain=$1`, domain).Scan(&domainID)
	if err != nil {
		return err
	}
	dnsResult := "resolved"
	if len(result.Check.Addresses) == 0 {
		dnsResult = "failed"
	}
	if result.Check.DNSStatus != "" {
		dnsResult = result.Check.DNSStatus
	}
	tcpResult := "failed"
	if result.Check.TCP443 {
		tcpResult = "success"
	}
	tlsResult := "failed"
	if result.Check.TLS {
		tlsResult = "success"
	}
	checkedAt := result.CheckedAt
	if checkedAt.IsZero() {
		checkedAt = time.Now().UTC()
	}
	_, err = tx.Exec(ctx, `INSERT INTO checks(domain_id,probe_id,dns_result,tcp_result,tls_result,http_status,response_time_ms,error,checked_at,job_id,country) VALUES($1,$2,$3,$4,$5,NULLIF($6,0),$7,NULLIF($8,''),$9,$10,$11) ON CONFLICT DO NOTHING`, domainID, probeID, dnsResult, tcpResult, tlsResult, result.Check.HTTPStatus, result.Check.ResponseTime.Milliseconds(), result.Check.Error, checkedAt, result.JobID, country)
	if err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// RecentResults reloads bounded, previously accepted checks after a controller restart.
func (s *Store) RecentResults(ctx context.Context, domain string, since time.Time) ([]classifier.ProbeResult, error) {
	if s == nil || s.pool == nil {
		return nil, fmt.Errorf("storage unavailable")
	}
	rows, err := s.pool.Query(ctx, `SELECT c.job_id,c.probe_id,COALESCE(c.country,''),c.checked_at,c.tcp_result='success',c.tls_result='success',COALESCE(c.http_status,0),COALESCE(c.error,''),COALESCE(c.dns_result,'')
FROM checks c JOIN domains d ON d.id=c.domain_id
WHERE d.domain=$1 AND c.checked_at >= $2 AND c.job_id IS NOT NULL
ORDER BY c.checked_at DESC LIMIT 128`, strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), ".")), since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	results := []classifier.ProbeResult{}
	for rows.Next() {
		var r classifier.ProbeResult
		if err := rows.Scan(&r.JobID, &r.ProbeID, &r.Country, &r.CheckedAt, &r.Check.TCP443, &r.Check.TLS, &r.Check.HTTPStatus, &r.Check.Error, &r.Check.DNSStatus); err != nil {
			return nil, err
		}
		r.Check.TCP80 = !r.Check.TCP443 && r.Check.HTTPStatus > 0
		r.Country = strings.TrimSpace(r.Country)
		r.Check.Domain = domain
		results = append(results, r)
	}
	return results, rows.Err()
}

// DeleteOldChecks removes no more than limit checks with a checked_at timestamp
// strictly before cutoff. Call it periodically with a small batch size to keep
// cleanup work bounded and avoid long-running DELETE statements.
func (s *Store) DeleteOldChecks(ctx context.Context, cutoff time.Time, limit int) (int64, error) {
	if s == nil || s.pool == nil {
		return 0, fmt.Errorf("storage unavailable")
	}
	if cutoff.IsZero() {
		return 0, fmt.Errorf("cleanup cutoff is required")
	}
	if limit <= 0 {
		return 0, fmt.Errorf("cleanup limit must be positive")
	}
	tag, err := s.pool.Exec(ctx, `WITH stale AS (
		SELECT ctid FROM checks WHERE checked_at < $1 ORDER BY checked_at LIMIT $2
	) DELETE FROM checks AS c USING stale WHERE c.ctid = stale.ctid`, cutoff, limit)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}
