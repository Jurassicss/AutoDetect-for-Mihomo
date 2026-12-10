package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"autodetect/internal/config"
	"autodetect/internal/sshservers"
	"autodetect/internal/verification"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func loadSSHServers(ctx context.Context, db *pgxpool.Pool, legacy config.ForeignSSHConfig) (*sshservers.Manager, error) {
	seed := sshservers.Document{Revision: 1, Items: []sshservers.Server{}}
	if legacy.Host != "" {
		seed.Items = append(seed.Items, sshservers.Server{ID: "primary", Name: "Основной SSH сервер", ForeignSSHConfig: legacy})
	}
	if db == nil {
		return sshservers.New(seed, nil, nil)
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var raw []byte
	err := db.QueryRow(ctx, `SELECT value FROM app_settings WHERE key='ssh_servers'`).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		seed, err = sshservers.Normalize(seed)
		if err != nil {
			return nil, err
		}
		raw, err = json.Marshal(seed)
		if err != nil {
			return nil, err
		}
		_, err = db.Exec(ctx, `INSERT INTO app_settings(key,value) VALUES('ssh_servers',$1::jsonb) ON CONFLICT(key) DO NOTHING`, string(raw))
		if err != nil {
			return nil, err
		}
		err = db.QueryRow(ctx, `SELECT value FROM app_settings WHERE key='ssh_servers'`).Scan(&raw)
	}
	if err != nil {
		return nil, err
	}
	var doc sshservers.Document
	if err = json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	return sshservers.New(doc, func(ctx context.Context, previous int64, d sshservers.Document) error {
		ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		b, e := json.Marshal(d)
		if e != nil {
			return e
		}
		tag, e := db.Exec(ctx, `UPDATE app_settings SET value=$1::jsonb,updated_at=now() WHERE key='ssh_servers' AND (value->>'revision')::bigint=$2`, string(b), previous)
		if e != nil {
			return errors.New("SSH settings storage unavailable")
		}
		if tag.RowsAffected() != 1 {
			return sshservers.ErrConflict
		}
		return nil
	}, nil)
}

func recoverSSHServers(ctx context.Context, db *pgxpool.Pool, legacy config.ForeignSSHConfig, target *sshservers.Manager) {
	if db == nil {
		return
	}
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			restored, err := loadSSHServers(ctx, db, legacy)
			if err == nil {
				target.Activate(restored)
				return
			}
		}
	}
}

func registerSSHServers(mux *http.ServeMux, m *sshservers.Manager) {
	mux.HandleFunc("GET /api/v1/ssh-servers", func(w http.ResponseWriter, r *http.Request) { jsonResponse(w, m.Snapshot()) })
	mux.HandleFunc("PUT /api/v1/ssh-servers", func(w http.ResponseWriter, r *http.Request) {
		var doc sshservers.Document
		d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
		d.DisallowUnknownFields()
		if err := d.Decode(&doc); err != nil {
			http.Error(w, "invalid SSH server document", 400)
			return
		}
		if err := d.Decode(&struct{}{}); err != io.EOF {
			http.Error(w, "unexpected trailing data", 400)
			return
		}
		if _, err := sshservers.Normalize(doc); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		if err := m.Replace(r.Context(), doc); err != nil {
			code := http.StatusServiceUnavailable
			if errors.Is(err, sshservers.ErrConflict) {
				code = http.StatusConflict
			}
			http.Error(w, err.Error(), code)
			return
		}
		jsonResponse(w, m.Snapshot())
	})
	mux.HandleFunc("POST /api/v1/ssh-servers/{id}/test", func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			Domain string `json:"domain"`
		}
		d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
		d.DisallowUnknownFields()
		if err := d.Decode(&input); err != nil {
			http.Error(w, "provide a public domain", 400)
			return
		}
		domain, err := verification.ValidateDomain(input.Domain)
		if err != nil {
			http.Error(w, "invalid public domain", 400)
			return
		}
		check, err := m.Test(r.Context(), r.PathValue("id"), domain)
		if err != nil {
			http.Error(w, "SSH server not found", 404)
			return
		}
		jsonResponse(w, check)
	})
}
