package keyselector

import "testing"

// full_only: false
func TestKeySelectorKeepsImmutableCanonicalGeneration(t *testing.T) {
	for _, tc := range []struct {
		selector string
		want     bool
	}{
		{"projects/fixture-project/locations/us-central1/keyRings/ring/cryptoKeys/key/cryptoKeyVersions/1", true},
		{"projects/123456789/locations/us-central1/keyRings/ring/cryptoKeys/key/cryptoKeyVersions/9223372036854775807", true},
		{"projects/fixture-project/locations/us-central1/keyRings/ring/cryptoKeys/key/cryptoKeyVersions/01", false},
		{"projects/fixture-project/locations/us-central1/keyRings/ring/cryptoKeys/key/cryptoKeyVersions/9223372036854775808", false},
		{"projects/fixture-project/locations/us-central1/keyRings/ring/cryptoKeys/key", false},
		{"projects/fixture-project/locations/global/keyRings/ring/cryptoKeys/key/cryptoKeyVersions/1", false},
	} {
		if got := Valid(tc.selector, false); got != tc.want {
			t.Fatal("generation admission differs", tc.selector, got)
		}
	}
}
