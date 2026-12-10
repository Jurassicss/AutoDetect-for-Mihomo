package verification

import (
	"strings"
	"testing"
)

func TestConcreteReasonsAndManualPriority(t *testing.T) {
	ev := []Evidence{{Source: "controller-local", HTTPStatus: 404, NodeReachable: true, PageState: "page_error", Reason: "Узел доступен; HTTP 404 страницы"}}
	if got := DomainReason("uncertain", "reachable", 1, "", ev); !strings.Contains(got, "404") || !strings.Contains(got, "1/2") {
		t.Fatal(got)
	}
	if got := DomainReason("manual_proxy", "reachable", 2, "", ev); !strings.Contains(got, "вручную") {
		t.Fatal(got)
	}
	if got := DomainReason("uncertain", "", 0, "DNS refresh failed", ev); !strings.Contains(got, "DNS") {
		t.Fatal(got)
	}
	for _, failure := range []string{"TLS certificate error", "redirect loop", "HTTP response incomplete", "TCP 443 timeout"} {
		if got := FailureReason(failure); got == "" || got == failure {
			t.Fatal(got)
		}
	}
}
