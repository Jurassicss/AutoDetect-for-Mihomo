package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"autodetect/internal/config"
	"autodetect/internal/foreignssh"
	"autodetect/internal/sshservers"
)

func TestSSHServerAPIUpdateConflictAndLiveCheck(t *testing.T) {
	root := t.TempDir()
	m, err := sshservers.New(sshservers.Document{Revision: 1, Items: []sshservers.Server{}}, func(context.Context, int64, sshservers.Document) error { return nil }, func(_ context.Context, c config.ForeignSSHConfig, domain string) (foreignssh.Result, error) {
		if c.Host != "example.com" || domain != "example.com" {
			t.Error("test did not use stored endpoint")
		}
		return foreignssh.Result{HTTPStatus: 200, Available: true}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	registerSSHServers(mux, m)
	doc := sshservers.Document{Revision: 1, Items: []sshservers.Server{{ID: "second", Name: "Второй", ForeignSSHConfig: config.ForeignSSHConfig{Host: "example.com", User: "root", KeyPath: filepath.Join(root, "key"), KnownHostsPath: filepath.Join(root, "known_hosts"), Enabled: true}}}}
	body, _ := json.Marshal(doc)
	request := func(method, path string, data []byte) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, bytes.NewReader(data))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	if got := request("PUT", "/api/v1/ssh-servers", body); got.Code != 200 {
		t.Fatalf("save: %d %s", got.Code, got.Body.String())
	}
	if got := request("PUT", "/api/v1/ssh-servers", body); got.Code != 409 {
		t.Fatalf("stale save: %d", got.Code)
	}
	if got := request("POST", "/api/v1/ssh-servers/second/test", []byte(`{"domain":"example.com"}`)); got.Code != 200 {
		t.Fatalf("test: %d", got.Code)
	}
	got := request("GET", "/api/v1/ssh-servers", nil)
	var view sshservers.View
	if err := json.Unmarshal(got.Body.Bytes(), &view); err != nil {
		t.Fatal(err)
	}
	if len(view.Items) != 1 || view.Items[0].Port != 22 || !view.Checks["second"].OK {
		t.Fatalf("missing saved values or health: %+v", view)
	}
	if got := request("POST", "/api/v1/ssh-servers/second/test", []byte(`{"domain":"http://127.0.0.1"}`)); got.Code != 400 {
		t.Fatalf("unsafe domain: %d", got.Code)
	}
}
