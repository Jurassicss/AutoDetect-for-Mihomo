package verification

import "testing"

func TestValidateDomain(t *testing.T) {
	got, err := ValidateDomain("Пример.РФ.")
	if err != nil || got != "xn--e1afmkfd.xn--p1ai" {
		t.Fatalf("got %q, %v", got, err)
	}
	for _, bad := range []string{"localhost", "127.0.0.1", "https://example.com", "a..b"} {
		if _, err := ValidateDomain(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
