package gcp

import "testing"

// full_only: false
func TestCanonicalGenerationToken(t *testing.T) {
	for _, v := range []string{"", "0", "-1", "+1", "01", "9223372036854775808"} {
		if validStoreToken(v) {
			t.Errorf("invalid generation %q", v)
		}
	}
	for _, v := range []string{"1", "9223372036854775807"} {
		if !validStoreToken(v) {
			t.Errorf("valid generation %q", v)
		}
	}
}
