package tui

import (
	"encoding/json"
	"errors"
	tea "github.com/charmbracelet/bubbletea"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestRulesPageShowsPublishedProviders(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token" {
			t.Errorf("unexpected authorization header")
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/status":
			_, _ = w.Write([]byte(`{"status":"running","rules_version":"abc123","database":true}`))
		case "/api/v1/stats":
			_, _ = w.Write([]byte(`{"domains":12,"pending":3,"blocked":1,"geo_restricted":2,"ips":4,"checks":5,"verification_due":2,"measurements_24h":7,"last_measurement":"2026-12-07T16:00:00Z"}`))
		case "/api/v1/rules":
			_, _ = w.Write([]byte(`{"version":"abc123","proxy_domains":"payload:\n    - app.notion.com\n    - chatgpt.com\n","direct_domains":"payload: []\n","proxy_ips":"payload: []\n"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	m := New(server.URL, "test-token")
	m.page = "rules"
	msg := m.refresh()()
	updated, _ := m.Update(msg)
	view := updated.(Model).View()
	for _, want := range []string{"abc123", "app.notion.com", "chatgpt.com", "DIRECT — домены"} {
		if !strings.Contains(view, want) {
			t.Errorf("rules page missing %q: %s", want, view)
		}
	}
	if strings.Contains(view, "API пока не предоставляет") {
		t.Errorf("rules page still shows old placeholder: %s", view)
	}

	m.page = "stats"
	updated, _ = m.Update(m.refresh()())
	stats := updated.(Model).View()
	if !strings.Contains(stats, "Регионально ограничено: 2") {
		t.Errorf("statistics page did not decode geo_restricted: %s", stats)
	}
	if !strings.Contains(stats, "Проверок доступности за сутки: 7") || !strings.Contains(stats, "Сейчас готовы к проверке: 2") {
		t.Errorf("statistics page did not decode checks: %s", stats)
	}
}

func TestSSHFormUnicodeAndFailedSaveKeepsInput(t *testing.T) {
	m := New("http://unused", "token")
	m.page = "ssh"
	updated, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("a")})
	m = updated.(Model)
	if !m.sshForm || m.sshFormField != 1 {
		t.Fatal("add did not open named form")
	}
	updated, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("Германия"), Paste: true})
	m = updated.(Model)
	updated, _ = m.Update(tea.KeyMsg{Type: tea.KeyBackspace})
	m = updated.(Model)
	if !utf8.ValidString(m.sshFormValues[1]) || m.sshFormValues[1] != "Германи" {
		t.Fatal("Unicode paste/backspace broken")
	}
	updated, _ = m.Update(tea.KeyMsg{Type: tea.KeyUp})
	m = updated.(Model)
	if m.sshFormValues[1] != "Германи" {
		t.Fatal("control key was inserted")
	}
	updated, _ = m.Update(sshSavedMsg{err: errors.New("409 refresh required")})
	m = updated.(Model)
	if !m.sshForm || m.sshFormValues[1] != "Германи" || !strings.Contains(m.err, "409") {
		t.Fatal("failed save lost form or error")
	}
}
func TestSSHDeleteRequiresConfirmationAndToggleDoesNotMutateSnapshot(t *testing.T) {
	m := New("http://unused", "token")
	m.page = "ssh"
	m.sshServers = []SSHServer{{ID: "one", Enabled: true}}
	updated, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("d")})
	m = updated.(Model)
	if !m.sshConfirmDelete || cmd != nil {
		t.Fatal("delete did not request confirmation")
	}
	updated, cmd = m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	m = updated.(Model)
	if m.sshConfirmDelete || len(m.sshServers) != 1 || cmd != nil {
		t.Fatal("cancelled delete changed list")
	}
	updated, cmd = m.Update(tea.KeyMsg{Type: tea.KeySpace})
	m = updated.(Model)
	if cmd == nil || !m.sshServers[0].Enabled {
		t.Fatal("toggle changed state before server accepted it")
	}
}

func TestSSHRefreshCannotReplaceNewerSavedRevision(t *testing.T) {
	m := New("http://unused", "token")
	m.page = "ssh"
	m.sshRevision = 3
	m.sshServers = []SSHServer{{ID: "saved"}}
	for _, msg := range []refreshMsg{{page: "menu"}, {page: "ssh", ssh: sshResponse{Revision: 2, Items: []SSHServer{{ID: "stale"}}}}} {
		updated, _ := m.Update(msg)
		m = updated.(Model)
		if m.sshRevision != 3 || len(m.sshServers) != 1 || m.sshServers[0].ID != "saved" {
			t.Fatal("stale request replaced settings")
		}
	}
}

func TestSSHPageAddEditAndTest(t *testing.T) {
	saved := sshResponse{MaxParallel: 9, Items: []SSHServer{{ID: "id-one", Name: "Old Germany", Enabled: true, Host: "203.0.113.3", Port: 22, User: "root", KeyPath: "/old-key", KnownHostsPath: "/old-known-hosts", TimeoutSeconds: 3}}}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/api/v1/status":
			_, _ = w.Write([]byte(`{"status":"running","database":true}`))
		case r.URL.Path == "/api/v1/stats":
			_, _ = w.Write([]byte(`{}`))
		case r.URL.Path == "/api/v1/ssh-servers" && r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode(saved)
		case r.URL.Path == "/api/v1/ssh-servers" && r.Method == http.MethodPut:
			if r.Header.Get("Authorization") != "Bearer token" {
				t.Error("missing auth")
			}
			var req sshResponse
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Error(err)
			}
			saved.Items = req.Items
			saved.MaxParallel = req.MaxParallel
			saved.Revision++
			_ = json.NewEncoder(w).Encode(map[string]any{"revision": saved.Revision})
		case strings.HasSuffix(r.URL.Path, "/test"):
			_ = json.NewEncoder(w).Encode(SSHCheck{OK: true, HTTPStatus: 200})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	m := New(server.URL, "token")
	m.page = "ssh"
	m.sshMaxParallel = 9
	m.sshServers = append([]SSHServer(nil), saved.Items...)
	m.sshFormValues = []string{"id-one", "Germany", "да", "203.0.113.4", "22", "root", "/etc/key", "/etc/known_hosts", "3"}
	m.sshSelected = 0
	cmd := m.sshSave()
	if msg := cmd(); msg.(sshSavedMsg).err != nil {
		t.Fatal(msg.(sshSavedMsg).err)
	}
	if len(saved.Items) != 1 || saved.Items[0].Host != "203.0.113.4" || saved.Items[0].KeyPath != "/etc/key" {
		t.Fatalf("not saved: %+v", saved)
	}
	if saved.MaxParallel != 9 {
		t.Fatalf("normal server edit did not preserve max_parallel: %d", saved.MaxParallel)
	}
	m.sshServers = saved.Items
	m.sshChecks = map[string]SSHCheck{"id-one": {OK: true, HTTPStatus: 200}}
	if !strings.Contains(m.View(), "SSH серверы") && !strings.Contains(strings.Join(menu, " "), "SSH серверы") {
		t.Fatal("SSH menu missing")
	}
	if !strings.Contains(m.View(), "Одновременных SSH подключений: 9") {
		t.Fatal("SSH screen does not show global concurrency limit")
	}
	updated, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("c")})
	m = updated.(Model)
	if !m.sshLimitEditing || m.sshLimitText != "9" {
		t.Fatal("C did not open the concurrency editor with the current value")
	}
	updated, _ = m.Update(tea.KeyMsg{Type: tea.KeyBackspace})
	m = updated.(Model)
	updated, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("3")})
	m = updated.(Model)
	updated, cmd = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = updated.(Model)
	if cmd == nil {
		t.Fatal("Enter did not save the concurrency limit")
	}
	if msg := cmd(); msg.(sshSavedMsg).err != nil {
		t.Fatal(msg.(sshSavedMsg).err)
	}
	if saved.MaxParallel != 3 || len(saved.Items) != 1 || saved.Items[0].ID != "id-one" {
		t.Fatalf("concurrency edit did not save limit while preserving hosts: %+v", saved)
	}
	msg := m.sshTest("id-one")()
	if msg.(sshTestMsg).err != nil {
		t.Fatal(msg.(sshTestMsg).err)
	}
}
