// Package api exposes the authenticated administrative HTTP endpoints.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"autodetect/internal/detector"
	"autodetect/internal/filters"
	"autodetect/internal/storage"
)

type Backend interface {
	Stats(context.Context) (storage.Stats, error)
	SearchDomains(context.Context, string, string, int, int) ([]storage.Domain, int64, error)
	SetStatus(context.Context, string, string, float64) error
	GetDomain(context.Context, string) (storage.Domain, error)
}
type FilterSettings interface {
	GetFilters(context.Context) (filters.Config, error)
	PutFilters(context.Context, filters.Config) error
}
type FilterFieldSettings interface {
	PatchFilterField(context.Context, string, []string, []string) (filters.Config, error)
}
type API struct {
	Store            Backend
	Checker          detector.Checker
	Filters          filters.Config
	Probes           any
	FilterStore      FilterSettings
	OnFiltersChanged func(filters.Config) error
	OnManualChanged  func(context.Context) error
}

func (a *API) Handler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /api/v1/status", func(w http.ResponseWriter, r *http.Request) { write(w, 200, map[string]string{"status": "running"}) })
	m.HandleFunc("GET /api/v1/stats", func(w http.ResponseWriter, r *http.Request) {
		if a.Store == nil {
			fail(w, 503, "storage unavailable")
			return
		}
		v, e := a.Store.Stats(r.Context())
		if e != nil {
			fail(w, 503, "storage unavailable")
			return
		}
		write(w, 200, v)
	})
	m.HandleFunc("GET /api/v1/domains", func(w http.ResponseWriter, r *http.Request) {
		if a.Store == nil {
			fail(w, 503, "storage unavailable")
			return
		}
		limit, e := queryInt(r, "limit", 100)
		if e != nil {
			fail(w, 400, "invalid limit")
			return
		}
		offset, e := queryInt(r, "offset", 0)
		if e != nil {
			fail(w, 400, "invalid offset")
			return
		}
		if limit < 1 || limit > 500 || offset < 0 {
			fail(w, 400, "invalid pagination")
			return
		}
		search := strings.TrimSpace(r.URL.Query().Get("search"))
		status := strings.TrimSpace(r.URL.Query().Get("status"))
		v, total, e := a.Store.SearchDomains(r.Context(), search, status, limit, offset)
		if e != nil {
			fail(w, 503, "storage unavailable")
			return
		}
		write(w, 200, map[string]any{"items": v, "limit": limit, "offset": offset, "total": total})
	})
	m.HandleFunc("GET /api/v1/domains/{domain}", func(w http.ResponseWriter, r *http.Request) {
		if a.Store == nil {
			fail(w, 503, "storage unavailable")
			return
		}
		d := strings.ToLower(strings.TrimSuffix(r.PathValue("domain"), "."))
		x, e := a.Store.GetDomain(r.Context(), d)
		if e != nil {
			fail(w, 404, "domain not found")
			return
		}
		write(w, 200, x)
	})
	m.HandleFunc("PATCH /api/v1/domains/{domain}", func(w http.ResponseWriter, r *http.Request) {
		if a.Store == nil {
			fail(w, 503, "storage unavailable")
			return
		}
		var b struct {
			Status string `json:"status"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&b) != nil || !(b.Status == "manual_direct" || b.Status == "manual_proxy") {
			fail(w, 400, "status must be manual_direct or manual_proxy")
			return
		}
		e := a.Store.SetStatus(r.Context(), strings.ToLower(strings.TrimSuffix(r.PathValue("domain"), ".")), b.Status, 1)
		if e != nil {
			fail(w, 404, "domain not found")
			return
		}
		if a.OnManualChanged != nil {
			if e := a.OnManualChanged(r.Context()); e != nil {
				fail(w, 500, "rule update failed")
				return
			}
		}
		write(w, 200, map[string]bool{"updated": true})
	})
	m.HandleFunc("POST /api/v1/domains/check", func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Domain string `json:"domain"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&b) != nil || b.Domain == "" {
			fail(w, 400, "domain required")
			return
		}
		write(w, 200, a.Checker.Check(r.Context(), b.Domain))
	})
	m.HandleFunc("GET /api/v1/filters", func(w http.ResponseWriter, r *http.Request) {
		if a.FilterStore != nil {
			c, e := a.FilterStore.GetFilters(r.Context())
			if e != nil {
				fail(w, 503, "filter settings unavailable")
				return
			}
			write(w, 200, c)
			return
		}
		write(w, 200, a.Filters)
	})
	m.HandleFunc("PUT /api/v1/filters", func(w http.ResponseWriter, r *http.Request) {
		if a.FilterStore == nil {
			fail(w, 503, "filter settings unavailable")
			return
		}
		var c filters.Config
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 65536))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&c) != nil {
			fail(w, 400, "invalid filter document")
			return
		}
		if _, e := filters.New(c, nil); e != nil {
			fail(w, 400, "invalid filters: "+e.Error())
			return
		}
		if e := a.FilterStore.PutFilters(r.Context(), c); e != nil {
			fail(w, 503, "filter settings unavailable")
			return
		}
		if a.OnFiltersChanged != nil {
			if e := a.OnFiltersChanged(c); e != nil {
				fail(w, 500, "filter update failed")
				return
			}
		}
		write(w, 200, map[string]bool{"updated": true})
	})
	m.HandleFunc("PATCH /api/v1/filters", func(w http.ResponseWriter, r *http.Request) {
		fieldStore, ok := a.FilterStore.(FilterFieldSettings)
		if !ok {
			fail(w, 503, "filter settings unavailable")
			return
		}
		var request struct {
			Field  string   `json:"field"`
			Before []string `json:"before"`
			Values []string `json:"values"`
		}
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 65536))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&request) != nil {
			fail(w, 400, "invalid filter field update")
			return
		}
		var trailing any
		if err := decoder.Decode(&trailing); err != io.EOF {
			fail(w, 400, "invalid filter field update")
			return
		}
		if _, err := filters.FieldValues(filters.Config{}, request.Field); err != nil {
			fail(w, 400, "invalid filter field")
			return
		}
		updated, err := fieldStore.PatchFilterField(r.Context(), request.Field, request.Before, request.Values)
		if errors.Is(err, filters.ErrConflict) {
			fail(w, 409, "filter field changed; reload and retry")
			return
		}
		if errors.Is(err, filters.ErrInvalid) {
			fail(w, 400, "invalid filters: "+err.Error())
			return
		}
		if err != nil {
			fail(w, 503, "filter settings unavailable")
			return
		}
		if a.OnFiltersChanged != nil {
			if err := a.OnFiltersChanged(updated); err != nil {
				fail(w, 500, "filter update failed")
				return
			}
		}
		write(w, 200, map[string]bool{"updated": true})
	})
	m.HandleFunc("GET /api/v1/probes", func(w http.ResponseWriter, r *http.Request) { write(w, 200, a.Probes) })
	return m
}
func write(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func fail(w http.ResponseWriter, status int, msg string) {
	write(w, status, map[string]string{"error": msg})
}
func queryInt(r *http.Request, key string, def int) (int, error) {
	raw := r.URL.Query().Get(key)
	if raw == "" {
		return def, nil
	}
	v, e := strconv.Atoi(raw)
	return v, e
}
