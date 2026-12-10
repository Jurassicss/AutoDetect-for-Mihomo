// Package classifier derives conservative domain status from independent probe checks.
package classifier

import (
	"sort"
	"strings"
	"time"

	"autodetect/internal/detector"
	"autodetect/internal/verification"
)

type ProbeResult struct {
	JobID     string
	ProbeID   string
	Country   string
	CheckedAt time.Time
	Check     detector.Result
}
type Policy struct {
	MinConfirmations int
	MaxAge           time.Duration
}
type Decision struct {
	Status     string
	Confidence float64
	Reason     string
}

// Classify requires distinct probes from Russia and abroad. A single HTTP
// status (including 403/429) is never treated as proof of blocking.
func Classify(results []ProbeResult, manualOverride string, now time.Time, policy Policy) Decision {
	switch strings.ToLower(manualOverride) {
	case "direct":
		return Decision{"manual_direct", 1, "manual override"}
	case "proxy":
		return Decision{"manual_proxy", 1, "manual override"}
	}
	min := policy.MinConfirmations
	if min < 2 {
		min = 2
	}
	age := policy.MaxAge
	if age <= 0 {
		age = 24 * time.Hour
	}
	if now.IsZero() {
		now = time.Now()
	}
	ruFail, foreignOK := map[string][]time.Time{}, map[string][]time.Time{}
	ruOK, foreignFail := map[string][]time.Time{}, map[string][]time.Time{}
	foreignGeoFail := map[string][]time.Time{}
	seenJobs := map[string]bool{}
	for _, r := range results {
		if r.ProbeID == "" || r.JobID == "" || seenJobs[r.JobID] || now.Sub(r.CheckedAt) > age || r.CheckedAt.After(now.Add(5*time.Minute)) {
			continue
		}
		seenJobs[r.JobID] = true
		country := strings.ToUpper(r.Country)
		state := observationState(r.Check)
		if state == 0 {
			continue
		}
		if country == "RU" {
			if state > 0 {
				ruOK[r.ProbeID] = append(ruOK[r.ProbeID], r.CheckedAt)
			} else {
				ruFail[r.ProbeID] = append(ruFail[r.ProbeID], r.CheckedAt)
			}
		} else if country != "" {
			if state > 0 {
				foreignOK[r.ProbeID] = append(foreignOK[r.ProbeID], r.CheckedAt)
			} else if state == -2 {
				foreignGeoFail[r.ProbeID] = append(foreignGeoFail[r.ProbeID], r.CheckedAt)
			} else {
				foreignFail[r.ProbeID] = append(foreignFail[r.ProbeID], r.CheckedAt)
			}
		}
	}
	if repeated(ruFail, min) && repeated(foreignOK, min) {
		return Decision{"blocked", 0.9, "repeated Russian failures and foreign successes"}
	}
	if repeated(ruOK, min) && repeated(foreignGeoFail, min) {
		return Decision{"geo_restricted", 0.85, "repeated Russian successes and foreign HTTP 451 responses"}
	}
	if repeated(ruOK, min) && repeated(foreignFail, min) {
		return Decision{"ru_only", 0.85, "repeated Russian successes and foreign network failures"}
	}
	if repeated(ruFail, min) && repeated(foreignFail, min) {
		return Decision{"unavailable", 0.8, "repeated failures in both regions"}
	}
	if repeated(ruOK, min) {
		return Decision{"available", 0.8, "available from multiple Russian probes"}
	}
	if repeated(foreignOK, min) && len(ruFail) == 0 {
		return Decision{"uncertain", 0.5, "foreign availability without sufficient Russian evidence"}
	}
	return Decision{"uncertain", 0, "insufficient or conflicting probe evidence"}
}

// observationState returns 1 for reachable, -1 for a network failure, -2 for
// HTTP 451, and 0 for an ambiguous response.
// for ambiguous HTTP responses or certificate errors. Ambiguous results never
// become evidence of blocking merely because another region got HTTP 200.
func observationState(r detector.Result) int {
	if r.BotChallenge || r.BlockPage || r.HTTPStatus == 403 || r.HTTPStatus == 429 {
		return 0
	}
	if r.HTTPStatus == 451 && r.Error == "" {
		return -2
	}
	if r.TCP443 && r.TLS && r.Error == "" && !r.RegionalBlock && verification.RouteUsableHTTP(r.HTTPStatus) {
		return 1
	}
	if r.TCP80 && (r.Error == "" || strings.HasPrefix(r.Error, "TCP 443")) && !r.RegionalBlock && verification.RouteUsableHTTP(r.HTTPStatus) {
		return 1
	}
	if r.DNSStatus == "DNS NXDOMAIN" {
		return -1
	}
	if r.TCP443 && !r.TLS && (strings.Contains(r.Error, "connection reset") || strings.Contains(r.Error, "timeout")) {
		return -1
	}
	if !r.TCP443 && !r.TCP80 && strings.HasPrefix(r.Error, "TCP 443") {
		return -1
	}
	return 0
}

func repeated(samples map[string][]time.Time, min int) bool {
	for _, times := range samples {
		if len(times) < min {
			continue
		}
		sort.Slice(times, func(i, j int) bool { return times[i].Before(times[j]) })
		if times[len(times)-1].Sub(times[0]) >= 5*time.Minute {
			return true
		}
	}
	return false
}
