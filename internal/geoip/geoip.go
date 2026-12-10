// Package geoip provides offline country lookups from a local MaxMind MMDB.
// The database file must be provisioned by the operator; this package never
// downloads or updates it automatically.
package geoip

import (
	"net"
	"strings"
	"sync"

	"github.com/oschwald/maxminddb-golang"
)

// Reader is a concurrency-safe local GeoIP country database.
type Reader struct {
	db        *maxminddb.Reader
	closeOnce sync.Once
	closeErr  error
}

type countryRecord struct {
	Country struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"country"`
	RegisteredCountry struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"registered_country"`
}

// Open opens a local MMDB file. It accepts both GeoLite2-Country and
// GeoIP2-Country style records. Missing entries return ("", false).
func Open(path string) (*Reader, error) {
	db, err := maxminddb.Open(path)
	if err != nil {
		return nil, err
	}
	return &Reader{db: db}, nil
}

// Country implements filters.CountryLookup. Country is preferred; when absent,
// registered_country is used as a fallback.
func (r *Reader) Country(ip net.IP) (string, bool) {
	if r == nil || r.db == nil || ip == nil {
		return "", false
	}
	var rec countryRecord
	if err := r.db.Lookup(ip, &rec); err != nil {
		return "", false
	}
	code := strings.ToUpper(strings.TrimSpace(rec.Country.ISOCode))
	if code == "" {
		code = strings.ToUpper(strings.TrimSpace(rec.RegisteredCountry.ISOCode))
	}
	return code, code != ""
}

// Close closes the underlying MMDB reader. It is safe to call more than once.
func (r *Reader) Close() error {
	if r == nil {
		return nil
	}
	r.closeOnce.Do(func() {
		if r.db != nil {
			r.closeErr = r.db.Close()
		}
	})
	return r.closeErr
}
