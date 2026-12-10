package filters

import (
	"errors"
	"reflect"
	"testing"
)

func TestFieldValuesAndWithFieldPreserveOtherFields(t *testing.T) {
	c := Config{Exclude: ExcludeConfig{TLDs: []string{"ru"}, Domains: []string{"keep.example"}}, Include: IncludeConfig{CIDRs: []string{"10.0.0.0/8"}}}
	got, err := FieldValues(c, "exclude.tld")
	if err != nil || !reflect.DeepEqual(got, []string{"ru"}) {
		t.Fatalf("FieldValues() = %v, %v", got, err)
	}
	got[0] = "mutated"
	updated, err := WithField(c, "include.domains", []string{"override.example"})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(updated.Exclude, c.Exclude) || !reflect.DeepEqual(updated.Include.CIDRs, c.Include.CIDRs) || !reflect.DeepEqual(updated.Include.Domains, []string{"override.example"}) {
		t.Fatalf("unexpected merged config: %#v", updated)
	}
}

func TestWithFieldRejectsUnknownAndInvalid(t *testing.T) {
	if _, err := FieldValues(Config{}, "exclude.nope"); err == nil {
		t.Fatal("expected unknown field error")
	}
	if _, err := WithField(Config{}, "include.cidr", []string{"not-a-cidr"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid, got %v", err)
	}
}
