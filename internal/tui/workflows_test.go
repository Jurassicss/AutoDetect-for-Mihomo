package tui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"autodetect/internal/filters"
	"autodetect/internal/verification"
	tea "github.com/charmbracelet/bubbletea"
)

func TestDomainEnterOnlyOpensDetailsAndRoutingNeedsConfirmation(t *testing.T) {
	m := New("http://unused", "token")
	m.page = "domains"
	m.domains = []Domain{{Name: "example.com", Status: "available"}}
	updated, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = updated.(Model)
	if m.page != "domain" || m.detailName != "example.com" || cmd == nil || m.confirmText != "" || m.busy {
		t.Fatal("Enter should open a read-only card")
	}
	m.detail = DomainDiagnostics{Observed: true, Name: "example.com", Status: "available"}
	updated, cmd = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("d")})
	m = updated.(Model)
	if cmd != nil || m.confirmText == "" {
		t.Fatal("DIRECT was applied without confirmation")
	}
	updated, cmd = m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	m = updated.(Model)
	if cmd != nil || m.confirmText != "" {
		t.Fatal("cancel must not change routing")
	}
}
func TestFilterEditPreservesOtherFields(t *testing.T) {
	original := filters.Config{Exclude: filters.ExcludeConfig{TLDs: []string{"ru", "su"}, Countries: []string{"RU"}, CIDRs: []string{"10.0.0.0/8"}, Domains: []string{"old.example.com"}}, Include: filters.IncludeConfig{Domains: []string{"keep.example.com"}}}
	var saved filters.Config
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/filters" {
			http.NotFound(w, r)
			return
		}
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(original)
			return
		}
		if r.Method != http.MethodPatch {
			t.Error("filter edits must use an atomic field update")
		}
		var patch struct {
			Field          string `json:"field"`
			Before, Values []string
		}
		if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
			t.Error(err)
		}
		if patch.Field != "exclude.domains" || !reflect.DeepEqual(patch.Before, original.Exclude.Domains) {
			t.Error("patch lacks selected-field concurrency guard")
		}
		saved = original
		saved.Exclude.Domains = patch.Values
		_, _ = w.Write([]byte(`{"updated":true}`))
	}))
	defer server.Close()
	m := New(server.URL, "token")
	m.page = "filters"
	m.filterConfig = original
	m.filterSelected = 3
	m.editing = true
	m.filterText = "new.example.com"
	_, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if cmd == nil {
		t.Fatal("save missing")
	}
	if msg := cmd().(filterSavedMsg); msg.err != nil {
		t.Fatal(msg.err)
	}
	expected := original
	expected.Exclude.Domains = []string{"new.example.com"}
	if !reflect.DeepEqual(saved, expected) {
		t.Fatalf("unrelated filters lost: %+v", saved)
	}
}
func TestSearchIsSentToServerAndPagingIsBounded(t *testing.T) {
	var query string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/status":
			_, _ = w.Write([]byte(`{}`))
		case "/api/v1/stats":
			_, _ = w.Write([]byte(`{}`))
		case "/api/v1/domains":
			query = r.URL.Query().Get("search")
			_, _ = w.Write([]byte(`{"items":[{"Name":"target.example.com","Reason":"Россия: HTTP 404; страница отсутствует."}],"total":1}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	m := New(server.URL, "token")
	m.page = "domains"
	m.search = "target"
	updated, _ := m.Update(m.refresh()())
	m = updated.(Model)
	if query != "target" || len(m.domains) != 1 || m.total != 1 || m.domains[0].Reason == "" {
		t.Fatal("search did not query database or decode reason")
	}
	_, _, list, _ := m.pageContent()
	if !strings.Contains(list, "Россия: HTTP 404") {
		t.Fatalf("list omitted API reason: %s", list)
	}
	updated, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRight})
	m = updated.(Model)
	if m.offset != 0 || cmd != nil {
		t.Fatal("pagination exceeded result count")
	}
}
func TestMenuHasNoPlaceholderPages(t *testing.T) {
	for _, p := range menuPages {
		if p == "dns" || p == "logs" || p == "backup" || p == "queue" || p == "probes" {
			t.Fatalf("placeholder menu page retained: %s", p)
		}
	}
	m := New("http://unused", "token")
	m.width = 80
	m.height = 24
	if !strings.Contains(m.View(), "Выход") {
		t.Fatal("main menu does not fit standard terminal")
	}
}

func TestOldDomainResponseCannotReplaceAnotherCard(t *testing.T) {
	m := New("http://unused", "token")
	m.page = "domain"
	m.detailName = "b.example.com"
	m.detail = DomainDiagnostics{Name: m.detailName, Observed: true}
	updated, _ := m.Update(refreshMsg{page: "domain", detailName: "a.example.com", detail: DomainDiagnostics{Name: "a.example.com", Observed: true}})
	m = updated.(Model)
	if m.detail.Name != "b.example.com" {
		t.Fatal("stale detail response changed the target for route actions")
	}
}
func TestPageChangeClearsOldRowsUntilResultsArrive(t *testing.T) {
	m := New("http://unused", "token")
	m.page = "domains"
	m.total = 30
	m.domains = []Domain{{Name: "old.example.com"}}
	updated, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRight})
	m = updated.(Model)
	if cmd == nil || m.offset != domainPageSize || len(m.domains) != 0 {
		t.Fatal("old page remains actionable during navigation")
	}
	_, cmd = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("d")})
	if cmd != nil {
		t.Fatal("a stale domain could be routed while loading")
	}
}

func TestDomainReasonsAndRecoveryPolicyShownInListAndDetail(t *testing.T) {
	m := New("http://unused", "token")
	m.page = "domains"
	m.domains = []Domain{{Name: "cdn.example.com", Status: "uncertain", Reason: "Россия: TLS-узел отвечает; страница вернула HTTP 404."}}
	_, _, list, _ := m.pageContent()
	for _, want := range []string{"Россия: TLS-узел отвечает; страница вернула HTTP 404"} {
		if !strings.Contains(list, want) {
			t.Fatalf("domain list missing %q: %s", want, list)
		}
	}
	m.page = "domain"
	m.loading = false
	m.detailName = "cdn.example.com"
	m.detail = DomainDiagnostics{Observed: true, Name: m.detailName, Status: "uncertain", ProxyRule: true, Reason: "Узел доступен; корневая страница вернула HTTP 404.", Evidence: []verification.Evidence{{Source: "controller-local", Country: "RU", HTTPStatus: 404, FinalDomain: "cdn.example.com", NodeReachable: true, PageState: "page_error", Reason: "Сервер доступен, но не нашёл ресурс по /."}, {Source: "foreign-ssh", Country: "DE", HTTPStatus: 200, FinalDomain: "cdn.example.com", NodeReachable: true, PageState: "ok"}}}
	_, _, body, _ := m.pageContent()
	for _, want := range []string{"Причина: Узел доступен; корневая страница вернула HTTP 404.", "controller-local / RU: HTTP-ответ получен; страница: ошибка страницы (HTTP 404)", "foreign-ssh / DE: HTTP-ответ получен; страница: ответ без ошибки страницы (HTTP 200)", "Правило PROXY сохранено", "двух последовательных успешных проверок из России", "ошибка страницы"} {
		if !strings.Contains(body, want) {
			t.Fatalf("domain diagnostics missing %q: %s", want, body)
		}
	}
	m.detail.ManualOverride = stringPointer("manual_proxy")
	_, _, body, _ = m.pageContent()
	if !strings.Contains(body, "Ручной PROXY не меняется автоматической проверкой") {
		t.Fatalf("manual routing explanation missing: %s", body)
	}
}
func stringPointer(s string) *string { return &s }
func TestDomainListKeepsLongReasonBoundedAndAvailableNamesNode(t *testing.T) {
	long := strings.Repeat("подробная причина ", 20)
	got := domainStatusText("available", long)
	if !strings.Contains(got, "Узел доступен из России") || len([]rune(got)) > 130 {
		t.Fatalf("list label is misleading or unbounded: %q", got)
	}
	if statusName("available") == "Доступен из России" {
		t.Fatal("availability label still implies the whole page works")
	}
	if evidenceNodeState(verification.Evidence{NodeReachable: true, PageState: "page_error"}) != "HTTP-ответ получен" {
		t.Fatal("reachable node with page error conflated")
	}
	if evidenceNodeState(verification.Evidence{FailureSource: "TLS handshake timeout"}) != "HTTP-ответ не получен" {
		t.Fatal("TLS error should remain a no-HTTP-response result")
	}
	if pageStateName("page_error") != "ошибка страницы" || pageStateName("challenge") != "проверка бота/CAPTCHA" {
		t.Fatal("page-state reasons are not translated")
	}
}
