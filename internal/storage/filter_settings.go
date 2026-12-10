package storage

import (
	"autodetect/internal/filters"
	"context"
	"encoding/json"
	"fmt"
	"reflect"
)

func (s *Store) GetFilters(ctx context.Context) (filters.Config, error) {
	if s == nil || s.pool == nil {
		return filters.Config{}, fmt.Errorf("storage unavailable")
	}
	var raw []byte
	e := s.pool.QueryRow(ctx, `SELECT value FROM app_settings WHERE key='filters'`).Scan(&raw)
	if e != nil {
		return filters.Config{}, e
	}
	var c filters.Config
	e = json.Unmarshal(raw, &c)
	return c, e
}
func (s *Store) PutFilters(ctx context.Context, c filters.Config) error {
	if s == nil || s.pool == nil {
		return fmt.Errorf("storage unavailable")
	}
	raw, e := json.Marshal(c)
	if e != nil {
		return e
	}
	_, e = s.pool.Exec(ctx, `INSERT INTO app_settings(key,value,updated_at) VALUES('filters',$1::jsonb,now()) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value,updated_at=now()`, raw)
	return e
}

// PatchFilterField atomically updates one field if it still matches before.
func (s *Store) PatchFilterField(ctx context.Context, field string, before, after []string) (filters.Config, error) {
	if s == nil || s.pool == nil {
		return filters.Config{}, fmt.Errorf("storage unavailable")
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return filters.Config{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var raw []byte
	if err = tx.QueryRow(ctx, `SELECT value FROM app_settings WHERE key='filters' FOR UPDATE`).Scan(&raw); err != nil {
		return filters.Config{}, err
	}
	var current filters.Config
	if err = json.Unmarshal(raw, &current); err != nil {
		return filters.Config{}, err
	}
	actual, err := filters.FieldValues(current, field)
	if err != nil {
		return filters.Config{}, err
	}
	if !sameStringSlice(actual, before) {
		return filters.Config{}, filters.ErrConflict
	}
	updated, err := filters.WithField(current, field, after)
	if err != nil {
		return filters.Config{}, err
	}
	raw, err = json.Marshal(updated)
	if err != nil {
		return filters.Config{}, err
	}
	if _, err = tx.Exec(ctx, `UPDATE app_settings SET value=$1::jsonb,updated_at=now() WHERE key='filters'`, raw); err != nil {
		return filters.Config{}, err
	}
	if err = tx.Commit(ctx); err != nil {
		return filters.Config{}, err
	}
	return updated, nil
}

func sameStringSlice(a, b []string) bool {
	if len(a) == 0 && len(b) == 0 {
		return true
	}
	return reflect.DeepEqual(a, b)
}

func (s *Store) EnsureFilters(ctx context.Context, c filters.Config) error {
	if s == nil || s.pool == nil {
		return fmt.Errorf("storage unavailable")
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx, `INSERT INTO app_settings(key,value) VALUES('filters',$1::jsonb) ON CONFLICT(key) DO NOTHING`, raw)
	return err
}
