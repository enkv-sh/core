package gcp

import (
	"enkv.sh/core/contract"
	"testing"
)

// full_only: false
func TestQualifiedKMSIdentitiesRefuseVersionsAndUnresolvedProjectAliases(t *testing.T) {
	a, b := encryptionBinding(t), encryptionBinding(t)
	a.KeySelector = "projects/fixture-project/locations/us-central1/keyRings/ring/cryptoKeys/key/cryptoKeyVersions/1"
	for _, tc := range []struct {
		name, selector string
		independent    bool
	}{
		{"same-parent", "projects/fixture-project/locations/us-central1/keyRings/ring/cryptoKeys/key/cryptoKeyVersions/2", false},
		{"possible-alias", "projects/123456789/locations/us-central1/keyRings/ring/cryptoKeys/key/cryptoKeyVersions/2", false},
		{"different-ring", "projects/123456789/locations/us-central1/keyRings/other/cryptoKeys/key/cryptoKeyVersions/2", true},
		{"different-project-id", "projects/another-project/locations/us-central1/keyRings/ring/cryptoKeys/key/cryptoKeyVersions/2", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b.KeySelector = tc.selector
			if got := contract.IndependentQualifiedKMSBindings(a, b, Contracts().KMS, DecodeKMSIdentities); got != tc.independent {
				t.Fatal("incorrect qualified separation", got)
			}
			left := contract.KMSBinding{Provider: a.Provider, KeySelector: a.KeySelector, SPKI: a.SPKI, Fingerprint: a.Fingerprint}
			right := contract.KMSBinding{Provider: b.Provider, KeySelector: b.KeySelector, SPKI: b.SPKI, Fingerprint: b.Fingerprint}
			if got := contract.IndependentPublicKMSBindings(left, right, Contracts().KMS, DecodeKMSIdentities); got != tc.independent {
				t.Fatal("public identity relation changed", got)
			}
		})
	}
}
