package geoip

import (
	"net"
	"os"
	"testing"

	"autodetect/internal/filters"
)

var _ filters.CountryLookup = (*Reader)(nil)

func TestOpenMissingFile(t *testing.T) {
	_, err := Open("missing.mmdb")
	if err == nil {
		t.Fatal("expected missing-file error")
	}
	if !os.IsNotExist(err) {
		t.Logf("MMDB open returned expected error: %v", err)
	}
}

func TestCountryHandlesNilAndUnopenedReader(t *testing.T) {
	var r *Reader
	if got, ok := r.Country(net.ParseIP("1.1.1.1")); ok || got != "" {
		t.Fatalf("nil reader Country()=(%q,%v), want empty,false", got, ok)
	}
	if got, ok := (&Reader{}).Country(nil); ok || got != "" {
		t.Fatalf("nil IP Country()=(%q,%v), want empty,false", got, ok)
	}
}
