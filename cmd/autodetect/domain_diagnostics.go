package main

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"autodetect/internal/rules"
	"autodetect/internal/verification"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"gopkg.in/yaml.v3"
)

type domainDiagnosticsResponse struct {
	Observed         bool                    `json:"observed"`
	Name             string                  `json:"name"`
	Status           string                  `json:"status"`
	Reason           string                  `json:"reason"`
	Requests         int64                   `json:"requests"`
	Confidence       float64                 `json:"confidence"`
	ManualOverride   *string                 `json:"manual_override"`
	LastSeen         *time.Time              `json:"last_seen"`
	LastChecked      *time.Time              `json:"last_checked"`
	VerifiedAt       *time.Time              `json:"verified_at"`
	Verdict          string                  `json:"verdict"`
	Streak           int                     `json:"streak"`
	ConfirmedVerdict string                  `json:"confirmed_verdict"`
	NextCheck        *time.Time              `json:"next_check"`
	LastError        string                  `json:"last_error"`
	Evidence         []verification.Evidence `json:"evidence"`
	ProxyRule        bool                    `json:"proxy_rule"`
}

// registerDomainDiagnostics adds a read-only endpoint for explaining the
// current observation and verification state of one public domain.
func registerDomainDiagnostics(mux *http.ServeMux, db *pgxpool.Pool, store *rules.Store) {
	mux.HandleFunc("GET /api/v1/domain-diagnostics/{domain}", func(w http.ResponseWriter, r *http.Request) {
		domain, err := verification.ValidateDomain(r.PathValue("domain"))
		if err != nil {
			http.Error(w, "invalid public domain", http.StatusBadRequest)
			return
		}

		response := domainDiagnosticsResponse{Name: domain, Evidence: []verification.Evidence{}, ProxyRule: publishedProxyRule(store, domain)}
		if db == nil {
			http.Error(w, "database unavailable", http.StatusServiceUnavailable)
			return
		}

		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		var manualOverride pgtype.Text
		var lastSeen, lastChecked, nextCheck, verifiedAt pgtype.Timestamptz
		var evidenceJSON []byte
		err = db.QueryRow(ctx, `
SELECT d.domain,d.status,d.requests_count,d.confidence,d.manual_override,d.last_seen,d.last_checked,
       COALESCE(v.verdict,''),COALESCE(v.streak,0),COALESCE(v.confirmed_verdict,''),v.next_check,COALESCE(v.last_error,''),v.last_checked,
       COALESCE((SELECT m.evidence FROM external_measurements m WHERE m.domain_id=d.id ORDER BY m.id DESC LIMIT 1),'[]'::jsonb)
FROM domains d
LEFT JOIN external_verifications v ON v.domain_id=d.id
WHERE d.domain=$1`, domain).Scan(
			&response.Name, &response.Status, &response.Requests, &response.Confidence, &manualOverride,
			&lastSeen, &lastChecked, &response.Verdict, &response.Streak, &response.ConfirmedVerdict,
			&nextCheck, &response.LastError, &verifiedAt, &evidenceJSON,
		)
		if err == nil {
			response.Observed = true
			response.ManualOverride = nullableString(manualOverride)
			response.LastSeen = nullableTime(lastSeen)
			response.LastChecked = nullableTime(lastChecked)
			response.NextCheck = nullableTime(nextCheck)
			response.VerifiedAt = nullableTime(verifiedAt)
			if err = json.Unmarshal(evidenceJSON, &response.Evidence); err != nil {
				http.Error(w, "diagnostic data unavailable", http.StatusServiceUnavailable)
				return
			}
			if response.Evidence == nil {
				response.Evidence = []verification.Evidence{}
			}
			response.Reason = verification.DomainReason(response.Status, response.Verdict, response.Streak, response.LastError, response.Evidence)
		} else if err == pgx.ErrNoRows {
			response.Reason = "Домен ещё не наблюдался"
		} else {
			http.Error(w, "diagnostic data unavailable", http.StatusServiceUnavailable)
			return
		}
		jsonResponse(w, response)
	})
}

func nullableString(value pgtype.Text) *string {
	if !value.Valid {
		return nil
	}
	text := value.String
	return &text
}

func nullableTime(value pgtype.Timestamptz) *time.Time {
	if !value.Valid {
		return nil
	}
	timestamp := value.Time
	return &timestamp
}

func publishedProxyRule(store *rules.Store, domain string) bool {
	if store == nil || store.Current() == nil {
		return false
	}
	var payload struct {
		Domains []string `yaml:"payload"`
	}
	if err := yaml.Unmarshal(store.Current().Domains, &payload); err != nil {
		return false
	}
	for _, candidate := range payload.Domains {
		if strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(candidate), "."), domain) {
			return true
		}
	}
	return false
}
