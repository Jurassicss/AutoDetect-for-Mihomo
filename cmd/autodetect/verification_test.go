package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"autodetect/internal/detector"
	"autodetect/internal/foreignssh"
	"autodetect/internal/verification"
)

func TestVerificationTransitionNeedsSeparatedRounds(t *testing.T) {
	now := time.Now().UTC()
	verdict, streak, confirmed := verificationTransition("", 0, nil, verification.Blocked, now, 5*time.Minute)
	if verdict != "blocked" || streak != 1 || confirmed {
		t.Fatalf("first block: %q %d %v", verdict, streak, confirmed)
	}
	verdict, streak, confirmed = verificationTransition(verdict, streak, &now, verification.Blocked, now.Add(time.Minute), 5*time.Minute)
	if confirmed || streak != 1 {
		t.Fatal("premature confirmation")
	}
	verdict, streak, confirmed = verificationTransition(verdict, streak, &now, verification.Blocked, now.Add(6*time.Minute), 5*time.Minute)
	if !confirmed || verdict != "blocked" || streak != 2 {
		t.Fatal("repeated block not confirmed")
	}
	verdict, streak, confirmed = verificationTransition(verdict, streak, &now, verification.Reachable, now.Add(7*time.Minute), 5*time.Minute)
	if confirmed || verdict != "reachable" || streak != 1 {
		t.Fatal("single RU success removed rule")
	}
	verdict, streak, confirmed = verificationTransition(verdict, streak, &now, verification.Inconclusive, now.Add(8*time.Minute), 5*time.Minute)
	if confirmed || verdict != "" || streak != 0 {
		t.Fatal("inconclusive result confirmed a change")
	}
	verdict, streak, confirmed = verificationTransition("reachable", 1, &now, verification.Reachable, now.Add(6*time.Minute), 5*time.Minute)
	if !confirmed || verdict != "reachable" || streak != 2 {
		t.Fatal("repeated RU success did not confirm removal")
	}
	verdict, streak, confirmed = verificationTransition("reachable", 1, &now, verification.Reachable, now.Add(25*time.Hour), 5*time.Minute)
	if confirmed || streak != 1 {
		t.Fatalf("stale result confirmed a change: %q %d", verdict, streak)
	}
	verdict, streak, confirmed = verificationTransition("", 0, nil, verification.GeoRestricted, now, 5*time.Minute)
	if verdict != "geo_restricted" || streak != 1 || confirmed {
		t.Fatalf("first regional restriction: %q %d %v", verdict, streak, confirmed)
	}
	verdict, streak, confirmed = verificationTransition(verdict, streak, &now, verification.GeoRestricted, now.Add(6*time.Minute), 5*time.Minute)
	if verdict != "geo_restricted" || streak != 2 || !confirmed {
		t.Fatalf("regional restriction not confirmed: %q %d %v", verdict, streak, confirmed)
	}
	verdict, streak, confirmed = verificationTransition("", 0, nil, verification.GeoSuspect, now, 5*time.Minute)
	if verdict != "" || streak != 0 || confirmed {
		t.Fatalf("uncorroborated regional restriction: %q %d %v", verdict, streak, confirmed)
	}
	verdict, streak, confirmed = verificationTransition("blocked", 1, &now, verification.Blocked, now.Add(70*time.Second), time.Minute)
	if verdict != "blocked" || streak != 2 || !confirmed {
		t.Fatalf("configured one-minute confirmation did not apply: %q %d %v", verdict, streak, confirmed)
	}
}

func TestLocalCorroborationRequiresWorkingTLSAndDenial(t *testing.T) {
	if !corroboratesGeoRestriction(detector.Result{TCP443: true, TLS: true, HTTPStatus: 403}) {
		t.Fatal("valid local denial rejected")
	}
	for _, r := range []detector.Result{
		{TCP443: true, TLS: true, HTTPStatus: 200},
		{TCP443: true, TLS: true, HTTPStatus: 403, Error: "HTTP request failed"},
		{TCP443: true, HTTPStatus: 403},
	} {
		if corroboratesGeoRestriction(r) {
			t.Fatalf("invalid local result accepted: %+v", r)
		}
	}
}

func TestLocalClassificationUsesTransitNetworkAndOptionalForeignCheck(t *testing.T) {
	blocked := detector.Result{TCP443: true, Error: "TLS handshake timeout"}
	control := detector.Result{TCP443: true, TLS: true, HTTPStatus: 200}
	if got := classifyLocal(detector.Result{TCP80: true, HTTPStatus: 200, Error: "TCP 443 timeout"}, control, true, nil); got != verification.Inconclusive {
		t.Fatal("HTTP-only site must not become a proxy rule")
	}
	if got := classifyLocal(blocked, control, true, nil); got != verification.Blocked {
		t.Fatalf("local transit failure must work without SSH: %v", got)
	}
	if got := classifyLocal(blocked, control, true, &foreignssh.Result{HTTPStatus: 503}); got != verification.Inconclusive {
		t.Fatalf("known foreign failure must veto a possible global outage: %v", got)
	}
	if got := classifyLocal(blocked, control, true, &foreignssh.Result{HTTPStatus: 200, Available: true}); got != verification.Blocked {
		t.Fatalf("foreign success must support local block: %v", got)
	}
	if got := classifyLocal(blocked, detector.Result{Error: "TCP 443 timeout"}, true, nil); got != verification.Inconclusive {
		t.Fatalf("failed local control must not publish a rule: %v", got)
	}
	if got := classifyLocal(detector.Result{Error: "TLS certificate error"}, control, false, nil); got != verification.Inconclusive {
		t.Fatalf("certificate error must not be a block: %v", got)
	}
	if got := classifyLocal(detector.Result{TCP443: true, TLS: true, HTTPStatus: 200}, detector.Result{}, false, &foreignssh.Result{HTTPStatus: 503}); got != verification.Reachable {
		t.Fatalf("local recovery must retire a rule regardless of foreign site: %v", got)
	}
	if got := classifyLocal(detector.Result{TCP443: true, TLS: true, HTTPStatus: 403}, detector.Result{}, false, nil); got != verification.Inconclusive {
		t.Fatalf("generic HTTP 403 is ambiguous: %v", got)
	}
	if got := classifyLocal(detector.Result{TCP443: true, TLS: true, HTTPStatus: 403, RegionalBlock: true}, detector.Result{}, false, nil); got != verification.GeoRestricted {
		t.Fatalf("explicit regional denial must be classified: %v", got)
	}
	if got := classifyLocal(detector.Result{TCP443: true, TLS: true, HTTPStatus: 200, BlockPage: true, RegionalBlock: true}, detector.Result{}, false, nil); got != verification.Blocked {
		t.Fatalf("ISP block page must be classified: %v", got)
	}
}

func TestConfirmLocalTransportFailureChecksDistinctAddresses(t *testing.T) {
	addresses := []string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4", "2001:db8::1"}
	var tried []string
	probe := func(_ context.Context, _, address string) error {
		tried = append(tried, address)
		return context.DeadlineExceeded
	}
	if !confirmLocalTransportFailure(context.Background(), "example.com", addresses, probe) {
		t.Fatal("all checked IPs timed out")
	}
	if len(tried) != 4 || tried[0] == tried[1] || tried[2] == tried[3] {
		t.Fatalf("expected four distinct checks, got %v", tried)
	}
	if !confirmLocalTransportFailure(context.Background(), "example.com", []string{"192.0.2.1"}, probe) {
		t.Fatal("IPv4-only failure was not checked")
	}
	if confirmLocalTransportFailure(context.Background(), "example.com", nil, probe) {
		t.Fatal("empty address set cannot prove failure")
	}
	probe = func(_ context.Context, _, address string) error {
		if address == "192.0.2.2" {
			return nil
		}
		return context.DeadlineExceeded
	}
	if confirmLocalTransportFailure(context.Background(), "example.com", addresses, probe) {
		t.Fatal("one healthy edge must veto local transport failure")
	}
	probe = func(context.Context, string, string) error {
		return errors.New("x509: certificate signed by unknown authority")
	}
	if confirmLocalTransportFailure(context.Background(), "example.com", addresses, probe) {
		t.Fatal("certificate failure is not proof of network blocking")
	}
	probe = func(_ context.Context, _, address string) error {
		if address == "2001:db8::1" {
			return errors.New("network is unreachable")
		}
		return context.DeadlineExceeded
	}
	if !confirmLocalTransportFailure(context.Background(), "example.com", addresses, probe) {
		t.Fatal("unsupported IPv6 route must not veto IPv4 failures")
	}
}

func TestPairedDenialRequiresHealthyMatchedEvidence(t *testing.T) {
	denied := detector.Result{TCP443: true, TLS: true, HTTPStatus: 403}
	healthy := detector.Result{TCP443: true, TLS: true, HTTPStatus: 200}
	foreign := foreignssh.Result{HTTPStatus: 200, Available: true}
	if got := classifyLocal(denied, healthy, false, &foreign); got != verification.Blocked {
		t.Fatalf("paired network denial: %v", got)
	}
	if got := classifyLocal(denied, healthy, false, nil); got != verification.Inconclusive {
		t.Fatal("403 became blocked without foreign evidence")
	}
	for _, control := range []detector.Result{{TLS: true, HTTPStatus: 302}, {TLS: true, HTTPStatus: 200, BotChallenge: true}, {TLS: true, HTTPStatus: 200, RegionalBlock: true}, {HTTPStatus: 200}} {
		if got := classifyLocal(denied, control, false, &foreign); got != verification.Inconclusive {
			t.Fatalf("bad control allowed: %+v", control)
		}
	}
	for _, remote := range []foreignssh.Result{{HTTPStatus: 502}, {HTTPStatus: 302, Available: true}, {HTTPStatus: 200, Available: true, BotChallenge: true}, {HTTPStatus: 200, Available: true, Error: "timeout"}} {
		if got := classifyLocal(denied, healthy, false, &remote); got != verification.Inconclusive {
			t.Fatalf("bad foreign evidence allowed: %+v", remote)
		}
	}
	denied.BotChallenge = true
	if got := classifyLocal(denied, healthy, false, &foreign); got != verification.Inconclusive {
		t.Fatal("captcha became a proxy rule")
	}
	for _, local := range []detector.Result{{TLS: true, HTTPStatus: 308}, {TLS: true, HTTPStatus: 200, BotChallenge: true}, {TLS: true, HTTPStatus: 200, RegionalBlock: true}} {
		if got := classifyLocal(local, healthy, false, nil); got == verification.Reachable {
			t.Fatalf("non-success became available: %+v", local)
		}
	}
}

func TestNodeReachabilityIsIndependentOfPageSuccess(t *testing.T) {
	control := detector.Result{TLS: true, HTTPStatus: 200}
	for _, code := range []int{200, 204, 400, 401, 404, 405, 410, 415, 422} {
		r := detector.Result{TCP443: true, TLS: true, HTTPStatus: code, NodeReachable: true}
		a := assessLocal(r, control, false, nil)
		if a.Outcome != verification.Reachable || a.Reason == "" {
			t.Fatalf("HTTP %d wrongly blocked/unknown: %+v", code, a)
		}
	}
	denied := detector.Result{Error: "TLS handshake timeout", TCP443: true}
	for _, code := range []int{200, 400, 401, 404, 405} {
		remote := foreignssh.Result{HTTPStatus: code, NodeReachable: true, Available: verification.RouteUsableHTTP(code)}
		a := assessLocal(denied, control, true, &remote)
		if a.Outcome != verification.Blocked {
			t.Fatalf("foreign HTTP%d did not prove node reachable: %+v", code, a)
		}
	}
	local403 := detector.Result{TCP443: true, TLS: true, HTTPStatus: 403, ResponseFingerprint: "same"}
	a := assessLocal(local403, control, false, &foreignssh.Result{HTTPStatus: 403, NodeReachable: true, ResponseFingerprint: "same"})
	if a.Outcome != verification.Inconclusive || a.Code != "same_application_denial" {
		t.Fatalf("same403 became block: %+v", a)
	}
	for _, code := range []int{429, 500, 502, 503} {
		a := assessLocal(detector.Result{TCP443: true, TLS: true, HTTPStatus: code}, control, false, nil)
		if a.Outcome != verification.Inconclusive || a.Reason == "" {
			t.Fatalf("service/error wrongly changes rule: %+v", a)
		}
	}
}

func TestDenialsDoNotCreateOrRetireRulesWithoutUsefulForeignEvidence(t *testing.T) {
	control := detector.Result{TLS: true, HTTPStatus: 200}
	timeout := detector.Result{TCP443: true, Error: "TLS handshake timeout"}
	for _, code := range []int{403, 429, 451, 500, 502, 503} {
		foreign := foreignssh.Result{NodeReachable: true, HTTPStatus: code}
		if a := assessLocal(timeout, control, true, &foreign); a.Outcome != verification.Inconclusive {
			t.Fatalf("foreignHTTP%d corroboratedtimeout: %+v", code, a)
		}
		for _, local := range []detector.Result{{TLS: true, HTTPStatus: 451}, {TLS: true, HTTPStatus: 200, RegionalBlock: true, BlockPage: true}} {
			if a := assessLocal(local, control, false, &foreign); a.Outcome != verification.Inconclusive {
				t.Fatalf("foreignHTTP%d failed to veto regionaldenial: %+v", code, a)
			}
		}
	}
	for _, local := range []detector.Result{{TLS: true, HTTPStatus: 403, ResponseFingerprint: "different"}, {TLS: true, HTTPStatus: 403, BlockPage: true, ResponseFingerprint: "same"}} {
		if a := assessLocal(local, control, false, &foreignssh.Result{HTTPStatus: 403, ResponseFingerprint: "same"}); a.Outcome != verification.Inconclusive {
			t.Fatalf("unmatched/blocked403 removedrule: %+v", a)
		}
	}
}
