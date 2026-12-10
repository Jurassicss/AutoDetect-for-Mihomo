package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync/atomic"
	"time"

	"autodetect/internal/config"
	"autodetect/internal/detector"
	"autodetect/internal/filters"
	"autodetect/internal/foreignssh"
	"autodetect/internal/rules"
	"autodetect/internal/verification"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// runVerification keeps outbound checks off the DNS and rule-serving paths.
func runVerification(ctx context.Context, db *pgxpool.Pool, cfg config.VerificationConfig, store *rules.Store, matcherRef *atomic.Pointer[filters.Matcher], foreign foreignProbe) {
	ticker := time.NewTicker(cfg.MinimumSpacing())
	defer ticker.Stop()
	active := make(chan struct{}, 8)
	turn := 0
	start := func() {
		select {
		case active <- struct{}{}:
		default:
			return
		}
		// Reserve every fourth slot for a due audit. This prevents a steady
		// candidate stream from starving daily rechecks of published rules.
		preferAudit := turn%4 == 3
		turn++
		go func() {
			defer func() { <-active }()
			if err := verifyNext(ctx, db, cfg, foreign, store, matcherRef, preferAudit); err != nil && !errors.Is(err, context.Canceled) {
				slog.Warn("verification deferred", "error", err)
			}
		}()
	}
	start()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			start()
		}
	}
}

type foreignProbe interface {
	Check(context.Context, string) (foreignssh.Result, error)
}
type verificationCandidate struct {
	id                      int64
	domain, status, verdict string
	streak                  int
	lastChecked             *time.Time
}

func verifyNext(ctx context.Context, db *pgxpool.Pool, cfg config.VerificationConfig, foreign foreignProbe, store *rules.Store, matcherRef *atomic.Pointer[filters.Matcher], preferAudit bool) error {
	qctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var d verificationCandidate
	// Confirm a promising verdict before retrying old inconclusive results.
	// Then check unclassified candidates, followed by routine audits.
	err := db.QueryRow(qctx, `SELECT d.id,d.domain,d.status,COALESCE(v.verdict,''),COALESCE(v.streak,0),v.last_checked
FROM domains d LEFT JOIN external_verifications v ON v.domain_id=d.id
WHERE d.manual_override IS NULL AND (d.status<>'excluded' OR v.domain_id IS NOT NULL) AND (v.next_check IS NULL OR v.next_check<=now())
ORDER BY CASE
 WHEN $1::boolean AND d.status IN ('blocked','geo_restricted') THEN -2
 WHEN $1::boolean AND d.status IN ('available','uncertain') THEN -1
 WHEN v.verdict IN ('blocked','reachable','geo_restricted') AND v.streak=1 THEN 0
 WHEN d.status='pending' THEN 1
 WHEN v.domain_id IS NULL THEN 2
 ELSE 3 END,
 COALESCE(v.next_check,now()),d.id LIMIT 1`, preferAudit).Scan(&d.id, &d.domain, &d.status, &d.verdict, &d.streak, &d.lastChecked)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	}
	// Claim before the outbound request. A failed local check leaves the published
	// decision intact and pushes the next attempt to the configured retry time.
	var claimed int64
	err = db.QueryRow(qctx, `INSERT INTO external_verifications(domain_id,next_check) VALUES($1,now()+$2::interval)
ON CONFLICT(domain_id) DO UPDATE SET next_check=EXCLUDED.next_check
WHERE external_verifications.next_check<=now() RETURNING domain_id`, d.id, fmt.Sprintf("%d seconds", cfg.ErrorIntervalSeconds)).Scan(&claimed)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil // Another worker claimed this due domain.
		}
		return err
	}
	matcher := matcherRef.Load()
	if matcher == nil || matcher.DomainExcluded(d.domain) {
		return deferVerification(ctx, db, d.id, cfg.RecheckInterval(), "")
	}
	excluded, err := refreshVerificationIPs(ctx, db, d.id, d.domain, matcher)
	if err != nil {
		_ = deferVerification(ctx, db, d.id, cfg.ErrorInterval(), "DNS refresh failed")
		return err
	}
	if excluded {
		tag, updateErr := db.Exec(ctx, `UPDATE domains SET status='excluded' WHERE id=$1 AND manual_override IS NULL AND status<>'excluded'`, d.id)
		if updateErr != nil {
			return updateErr
		}
		if tag.RowsAffected() > 0 {
			if err := rebuildRules(ctx, db, store, matcherRef, true); err != nil {
				return err
			}
		}
		return deferVerification(ctx, db, d.id, cfg.RecheckInterval(), "")
	}
	if d.status == "excluded" {
		if _, err := db.Exec(ctx, `UPDATE domains SET status='pending' WHERE id=$1 AND manual_override IS NULL AND status='excluded'`, d.id); err != nil {
			return err
		}
	}
	checker := detector.Checker{Timeout: 5 * time.Second}
	local := checker.Check(ctx, d.domain)
	status := "failed"
	if local.HTTPStatus > 0 {
		status = "finished"
	}
	evidence := []verification.Evidence{{Source: "controller-local", Country: "RU", Status: status, HTTPStatus: local.HTTPStatus, FailureSource: local.Error, BlockPage: local.BlockPage, ResponseFingerprint: local.ResponseFingerprint, NodeReachable: local.NodeReachable, PageState: local.PageState, RegionalBlock: local.RegionalBlock, BotChallenge: local.BotChallenge, FinalDomain: local.FinalDomain, RedirectChain: local.RedirectChain}}
	var control detector.Result
	targetDomain := local.FinalDomain
	if targetDomain == "" {
		targetDomain = d.domain
	}
	confirmedFailure := localTransportFailure(local) && confirmLocalTransportFailure(ctx, targetDomain, local.Addresses, probeTLSAddress)
	if confirmedFailure || (corroboratesGeoRestriction(local) && !local.BotChallenge) {
		control = checker.Check(ctx, "example.com")
		controlStatus := "failed"
		if control.HTTPStatus > 0 {
			controlStatus = "finished"
		}
		evidence = append(evidence, verification.Evidence{Source: "controller-control", Country: "RU", Status: controlStatus, HTTPStatus: control.HTTPStatus, FailureSource: control.Error, BlockPage: control.BlockPage, NodeReachable: control.NodeReachable, PageState: control.PageState, RegionalBlock: control.RegionalBlock, BotChallenge: control.BotChallenge, FinalDomain: control.FinalDomain, RedirectChain: control.RedirectChain})
	}
	var foreignResult *foreignssh.Result
	if foreign != nil && (confirmedFailure || corroboratesGeoRestriction(local) || (local.BlockPage && local.RegionalBlock)) {
		remote, remoteErr := foreign.Check(ctx, d.domain)
		if remoteErr != nil {
			failure := "SSH или HTTPS-проверка недоступна"
			if remote.Error != "" {
				failure = verification.ForeignFailureReason(remote.Error)
			}
			evidence = append(evidence, verification.Evidence{Source: "foreign-ssh", Country: "DE", Status: "unavailable", FailureSource: failure, HTTPStatus: remote.HTTPStatus, NodeReachable: remote.NodeReachable, PageState: remote.PageState, FinalDomain: remote.FinalDomain, RedirectChain: remote.RedirectChain})
		} else {
			foreignResult = &remote
			remoteStatus := "failed"
			if remote.HTTPStatus > 0 {
				remoteStatus = "finished"
			}
			evidence = append(evidence, verification.Evidence{Source: "foreign-ssh", Country: "DE", Status: remoteStatus, HTTPStatus: remote.HTTPStatus, BlockPage: remote.BlockPage, ResponseFingerprint: remote.ResponseFingerprint, NodeReachable: remote.NodeReachable, PageState: remote.PageState, RegionalBlock: remote.RegionalBlock, BotChallenge: remote.BotChallenge, FinalDomain: remote.FinalDomain, RedirectChain: remote.RedirectChain, FailureSource: remote.Error})
		}
	}
	assessment := assessLocal(local, control, confirmedFailure, foreignResult)
	evidence[0].Reason = assessment.Reason
	evidence[0].ReasonCode = assessment.Code
	return saveVerificationResult(ctx, db, cfg, store, matcherRef, d, assessment.Outcome, evidence)
}

// Save an actual measurement and rebuild the published snapshot only after a
// confirmed routing change. Kept separate so recovery is tested through SQL
// and the real YAML publication path with an isolated database.
func saveVerificationResult(ctx context.Context, db *pgxpool.Pool, cfg config.VerificationConfig, store *rules.Store, matcherRef *atomic.Pointer[filters.Matcher], d verificationCandidate, outcome verification.Outcome, evidence []verification.Evidence) error {
	checkedAt := time.Now().UTC()
	verdict, streak, confirmed := verificationTransition(d.verdict, d.streak, d.lastChecked, outcome, checkedAt, cfg.ConfirmationInterval())
	interval := cfg.CandidateInterval()
	if streak == 1 {
		interval = cfg.ConfirmationInterval()
	}
	if confirmed {
		interval = cfg.RecheckInterval()
	}
	if outcome == verification.Inconclusive {
		interval = cfg.ErrorInterval()
	}
	tx, err := db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	evidenceJSON, err := json.Marshal(evidence)
	if err != nil {
		return err
	}
	label := verdict
	if label == "" {
		label = "inconclusive"
	}
	_, err = tx.Exec(ctx, `INSERT INTO external_measurements(domain_id,outcome,evidence,checked_at) VALUES($1,$2,$3::jsonb,$4)`, d.id, label, string(evidenceJSON), checkedAt)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE external_verifications SET verdict=$2,streak=$3,last_checked=$6,next_check=now()+$4::interval,last_error='',confirmed_verdict=CASE WHEN $5 THEN $2 ELSE confirmed_verdict END WHERE domain_id=$1`, d.id, verdict, streak, fmt.Sprintf("%d seconds", int(interval.Seconds())), confirmed, checkedAt)
	if err != nil {
		return err
	}
	changed := false
	if outcome == verification.Inconclusive {
		// Ambiguous evidence invalidates an old claim of availability. Preserve
		// published PROXY decisions until repeated RU success confirms recovery.
		_, err = tx.Exec(ctx, `UPDATE domains SET status='uncertain',confidence=0,last_checked=now(),next_check=now()+$2::interval WHERE id=$1 AND manual_override IS NULL AND status IN ('pending','available')`, d.id, fmt.Sprintf("%d seconds", int(interval.Seconds())))
		if err != nil {
			return err
		}
	}
	if confirmed {
		status := "available"
		confidence := 0.8
		if verdict == "blocked" {
			status = "blocked"
			confidence = 0.9
		} else if verdict == "geo_restricted" {
			status = "geo_restricted"
			confidence = 0.9
		}
		tag, e := tx.Exec(ctx, `UPDATE domains SET status=$2,confidence=$3,last_checked=now(),next_check=now()+$4::interval WHERE id=$1 AND manual_override IS NULL AND status<>$2`, d.id, status, confidence, fmt.Sprintf("%d seconds", cfg.RecheckIntervalSeconds))
		if e != nil {
			return e
		}
		changed = tag.RowsAffected() > 0
	}
	if err = tx.Commit(ctx); err != nil {
		return err
	}
	if changed {
		if err = rebuildRules(ctx, db, store, matcherRef, true); err != nil {
			return err
		}
	}
	return nil
}

func corroboratesGeoRestriction(local detector.Result) bool {
	return local.TCP443 && local.TLS && local.Error == "" && (local.HTTPStatus == 403 || local.HTTPStatus == 451)
}

// refreshVerificationIPs records the current DNS snapshot before applying IP
// and country exclusions. A DNS failure keeps the last published rule unchanged.
func refreshVerificationIPs(ctx context.Context, db *pgxpool.Pool, id int64, domain string, matcher *filters.Matcher) (bool, error) {
	lookupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	addresses, err := net.DefaultResolver.LookupIPAddr(lookupCtx, domain)
	cancel()
	if err != nil {
		return false, fmt.Errorf("DNS lookup failed for verification: %w", err)
	}
	if len(addresses) == 0 {
		return false, errors.New("DNS lookup returned no addresses")
	}
	tx, err := db.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `DELETE FROM domain_ip_current WHERE domain_id=$1`, id); err != nil {
		return false, err
	}
	eligible := false
	for _, address := range addresses {
		if !matcher.IPExcluded(address.IP) {
			eligible = true
		}
		if _, err = tx.Exec(ctx, `INSERT INTO domain_ip_current(domain_id,ip,checked_at) VALUES($1,$2,now()) ON CONFLICT(domain_id,ip) DO UPDATE SET checked_at=EXCLUDED.checked_at`, id, address.IP.String()); err != nil {
			return false, err
		}
		if _, err = tx.Exec(ctx, `INSERT INTO domain_ips(domain_id,ip,first_seen,last_seen) VALUES($1,$2,now(),now()) ON CONFLICT(domain_id,ip) DO UPDATE SET last_seen=EXCLUDED.last_seen`, id, address.IP.String()); err != nil {
			return false, err
		}
	}
	if err = tx.Commit(ctx); err != nil {
		return false, err
	}
	return !eligible, nil
}

func localTransportFailure(local detector.Result) bool {
	if local.Error == "" || local.TLS || strings.HasPrefix(local.Error, "TLS certificate error") {
		return false
	}
	for _, prefix := range []string{"TCP 443 timeout", "TCP 443 connection reset", "TLS handshake timeout", "TLS handshake connection reset"} {
		if strings.HasPrefix(local.Error, prefix) {
			return true
		}
	}
	return false
}

type localAssessment struct {
	Outcome      verification.Outcome
	Code, Reason string
}

func assessment(outcome verification.Outcome, code, reason string) localAssessment {
	return localAssessment{outcome, code, reason}
}
func classifyLocal(local, control detector.Result, confirmedFailure bool, foreign *foreignssh.Result) verification.Outcome {
	return assessLocal(local, control, confirmedFailure, foreign).Outcome
}

func foreignNodeResponds(r *foreignssh.Result) bool {
	return r != nil && r.Error == "" && r.HTTPStatus >= 200 && r.HTTPStatus < 500 && !(r.HTTPStatus >= 300 && r.HTTPStatus < 400) && !r.BotChallenge && !r.BlockPage && !r.RegionalBlock
}
func foreignRouteUsable(r *foreignssh.Result) bool {
	return foreignNodeResponds(r) && verification.RouteUsableHTTP(r.HTTPStatus)
}
func assessLocal(local, control detector.Result, confirmedFailure bool, foreign *foreignssh.Result) localAssessment {
	unknown := verification.Inconclusive
	if local.TCP80 && (local.Error == "" || strings.HasPrefix(local.Error, "TCP 443")) && local.HTTPStatus >= 200 && local.HTTPStatus < 500 && !local.BlockPage && !local.BotChallenge {
		return assessment(unknown, "http_only", fmt.Sprintf("HTTP-порт отвечает %d; доступность HTTPS не подтверждена", local.HTTPStatus))
	}
	if local.BotChallenge {
		return assessment(unknown, "bot_challenge", fmt.Sprintf("Узел отвечает HTTP %d, но выдал проверку бота / CAPTCHA", local.HTTPStatus))
	}
	if local.Error != "" && !localTransportFailure(local) {
		return assessment(unknown, "local_check_error", verification.FailureReason(local.Error))
	}
	if local.TLS && local.Error == "" && !local.BlockPage && !local.RegionalBlock && verification.RouteUsableHTTP(local.HTTPStatus) {
		reason := fmt.Sprintf("Узел доступен из России: HTTP %d", local.HTTPStatus)
		if local.HTTPStatus >= 400 {
			reason = fmt.Sprintf("Узел доступен из России; HTTP %d — ошибка страницы /, не блокировка сети", local.HTTPStatus)
		}
		return assessment(verification.Reachable, "ru_node_reachable", reason)
	}
	if local.TLS && local.Error == "" && (local.HTTPStatus == 451 || local.RegionalBlock) {
		if foreign != nil && !foreignRouteUsable(foreign) {
			return assessment(unknown, "regional_denial_without_foreign_success", fmt.Sprintf("HTTP %d: региональный отказ из России; зарубежный HTTP %d не подтверждает работоспособность обхода", local.HTTPStatus, foreign.HTTPStatus))
		}
		if local.BlockPage && local.HTTPStatus != 403 && local.HTTPStatus != 451 {
			return assessment(verification.Blocked, "regional_block_page", fmt.Sprintf("HTTP %d: получена страница ограничения доступа", local.HTTPStatus))
		}
		return assessment(verification.GeoRestricted, "explicit_regional_denial", fmt.Sprintf("HTTP %d: страница сообщает о региональном ограничении", local.HTTPStatus))
	}
	if confirmedFailure {
		if !healthyControl(control) {
			return assessment(unknown, "local_control_failed", "Нет ответа от домена, но контрольная проверка из России тоже неуспешна")
		}
		if foreign != nil && !foreignRouteUsable(foreign) {
			reason := fmt.Sprintf("Из России соединение не проходит; зарубежный HTTP %d не подтверждает доступность сервиса", foreign.HTTPStatus)
			if foreign.BotChallenge {
				reason = "Из России соединение не проходит; зарубежная проверка остановлена CAPTCHA"
			}
			return assessment(unknown, "foreign_not_confirmed", reason)
		}
		reason := "Из России TCP/TLS не проходит на проверенных IP; контрольный узел отвечает"
		if foreign != nil {
			reason += fmt.Sprintf("; зарубежный узел отвечает HTTP %d", foreign.HTTPStatus)
		} else {
			reason += "; дополнительная SSH-проверка недоступна"
		}
		return assessment(verification.Blocked, "ru_transport_denied", reason)
	}
	if localTransportFailure(local) {
		return assessment(unknown, "transport_not_confirmed", verification.FailureReason(local.Error)+"; отказ не подтвердился на остальных IP")
	}
	if local.TLS && local.Error == "" && local.HTTPStatus == 403 {
		if !local.BlockPage && foreignNodeResponds(foreign) && foreign.HTTPStatus == 403 && local.ResponseFingerprint != "" && local.ResponseFingerprint == foreign.ResponseFingerprint {
			return assessment(unknown, "same_application_denial", "Узел отвечает; одинаковый HTTP 403 в обеих сетях — отказ приложения, восстановление доступа не подтверждено")
		}
		if foreignRouteUsable(foreign) && healthyControl(control) {
			return assessment(verification.Blocked, "ru_http_denial", fmt.Sprintf("Из России HTTP 403, зарубежный HTTP %d; контрольная проверка из России успешна", foreign.HTTPStatus))
		}
		if foreign != nil && foreign.HTTPStatus == 403 {
			return assessment(unknown, "different_denial_pages", "HTTP 403 в обеих сетях; совпадение страниц отказа не подтверждено, PROXY автоматически не снимается")
		}
		if foreign == nil {
			return assessment(unknown, "denial_needs_comparison", "HTTP 403: отказ доступа; зарубежная SSH-проверка недоступна")
		}
		return assessment(unknown, "denial_not_confirmed", fmt.Sprintf("HTTP 403 из России; зарубежный HTTP %d не подтверждает пользу PROXY", foreign.HTTPStatus))
	}
	if local.TLS && local.Error == "" && local.HTTPStatus == 429 {
		return assessment(unknown, "rate_limited", "Узел отвечает HTTP 429: ограничение частоты запросов, блокировка сети не подтверждена")
	}
	if local.TLS && local.Error == "" && local.HTTPStatus >= 500 {
		return assessment(unknown, "service_error", fmt.Sprintf("Узел отвечает HTTP %d: ошибка сервиса; смена маршрута не подтверждена", local.HTTPStatus))
	}
	if local.HTTPStatus >= 300 && local.HTTPStatus < 400 {
		return assessment(unknown, "incomplete_redirect", fmt.Sprintf("Узел отвечает HTTP %d; конечная страница после редиректа не подтверждена", local.HTTPStatus))
	}
	if local.BlockPage {
		return assessment(unknown, "application_denial", fmt.Sprintf("Узел отвечает HTTP %d, страница содержит отказ доступа без подтверждённой региональной причины", local.HTTPStatus))
	}
	return assessment(unknown, "no_usable_response", verification.FailureReason(local.Error))
}
func healthyControl(r detector.Result) bool {
	return r.TLS && r.Error == "" && !r.BlockPage && !r.BotChallenge && !r.RegionalBlock && r.HTTPStatus >= 200 && r.HTTPStatus < 300
}

type tlsAddressProbe func(context.Context, string, string) error

// confirmLocalTransportFailure rejects a single unhealthy CDN edge as evidence
// by trying up to four distinct DNS answers, including both IP families.
func confirmLocalTransportFailure(ctx context.Context, domain string, addresses []string, probe tlsAddressProbe) bool {
	var ipv4, ipv6 []string
	seen := make(map[string]bool)
	for _, address := range addresses {
		ip := net.ParseIP(address)
		if ip == nil || seen[ip.String()] {
			continue
		}
		seen[ip.String()] = true
		if ip.To4() != nil {
			ipv4 = append(ipv4, ip.String())
		} else {
			ipv6 = append(ipv6, ip.String())
		}
	}
	selected := make([]string, 0, 4)
	v4Count := min(3, len(ipv4))
	selected = append(selected, ipv4[:v4Count]...)
	if len(ipv6) > 0 {
		selected = append(selected, ipv6[0])
	}
	for _, address := range ipv4[v4Count:] {
		if len(selected) == 4 {
			break
		}
		selected = append(selected, address)
	}
	for _, address := range ipv6[min(1, len(ipv6)):] {
		if len(selected) == 4 {
			break
		}
		selected = append(selected, address)
	}
	if len(selected) == 0 {
		return false
	}
	failures := 0
	for _, address := range selected {
		attemptCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		err := probe(attemptCtx, domain, address)
		cancel()
		if err == nil {
			return false
		}
		if noRoute(err) {
			continue
		}
		if !transportDenied(err) {
			return false
		}
		failures++
	}
	return failures > 0
}

func probeTLSAddress(ctx context.Context, domain, address string) error {
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(address, "443"))
	if err != nil {
		return err
	}
	defer conn.Close()
	secure := tls.Client(conn, &tls.Config{ServerName: domain, MinVersion: tls.VersionTLS12})
	_ = secure.SetDeadline(time.Now().Add(3 * time.Second))
	return secure.HandshakeContext(ctx)
}

func transportDenied(err error) bool {
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	return errors.Is(err, io.EOF) || strings.Contains(strings.ToLower(err.Error()), "connection reset")
}

func noRoute(err error) bool {
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "network is unreachable") || strings.Contains(message, "no route to host") || strings.Contains(message, "address family not supported")
}

func deferVerification(ctx context.Context, db *pgxpool.Pool, id int64, interval time.Duration, message string) error {
	if len(message) > 300 {
		message = message[:300]
	}
	_, err := db.Exec(ctx, `UPDATE external_verifications SET next_check=now()+$2::interval,last_error=$3 WHERE domain_id=$1`, id, fmt.Sprintf("%d seconds", int(interval.Seconds())), message)
	return err
}

// Two consistent rounds separated by the configured interval are required to add or
// remove a rule. Inconclusive results reset only the pending confirmation;
// they never remove a published PROXY rule.
func verificationTransition(previous string, streak int, last *time.Time, outcome verification.Outcome, now time.Time, minimumGap time.Duration) (string, int, bool) {
	if outcome == verification.Inconclusive || outcome == verification.GeoSuspect {
		return "", 0, false
	}
	verdict := "blocked"
	if outcome == verification.Reachable {
		verdict = "reachable"
	} else if outcome == verification.GeoRestricted {
		verdict = "geo_restricted"
	}
	if previous != verdict {
		return verdict, 1, false
	}
	if last == nil || now.Sub(*last) > 24*time.Hour {
		return verdict, 1, false
	}
	if now.Sub(*last) < minimumGap {
		return verdict, streak, false
	}
	streak++
	return verdict, streak, streak >= 2
}
