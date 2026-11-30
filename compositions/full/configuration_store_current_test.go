package compositionfull

import (
	"path/filepath"
	"testing"

	"enkv.sh/compositions/configuration"
	"enkv.sh/core/contract"
)

// full_only: false
func TestPrepareStoreFlagsUseTheSelectedProviderPolicy(t *testing.T) {
	prefix, owner, empty, badOwner := "team/prod", "123456789012", "", "invalid-account"
	for _, tc := range []struct {
		provider    contract.Family
		region, key string
		owner       *string
	}{{contract.AWS, "us-east-1", "arn:aws:kms:us-east-1:123456789012:key/11111111-1111-1111-1111-111111111111", &owner}, {contract.GCP, "australia-southeast1", "projects/fixture-project/locations/australia-southeast1/keyRings/fixture/cryptoKeys/key1/cryptoKeyVersions/1", nil}} {
		request := PrepareRequest{Source: filepath.Join(t.TempDir(), "configuration.json"), Format: configuration.JSON, Recovery: &PrepareRecoveryRequest{Name: "recovered", Provider: tc.provider, Region: tc.region, Bucket: "fixture-bucket", Prefix: &prefix, ExpectedOwner: tc.owner, NormalSigningKey: &tc.key}}
		if !validPrepareRequest(request) {
			t.Fatal("selected provider current facade refused", tc.provider)
		}
		for _, fault := range []string{"unknown-code", "explicit-empty-owner", "provider-owner", "malformed-location"} {
			changed := request
			recovery := *request.Recovery
			changed.Recovery = &recovery
			switch fault {
			case "unknown-code":
				recovery.Provider = 255
			case "explicit-empty-owner":
				recovery.ExpectedOwner = &empty
			case "provider-owner":
				if tc.provider == contract.AWS {
					recovery.ExpectedOwner = &badOwner
				} else {
					recovery.ExpectedOwner = &owner
				}
			case "malformed-location":
				recovery.Region = "///"
			}
			if validPrepareRequest(changed) {
				t.Fatal("invalid input bypassed selected provider", tc.provider, fault)
			}
		}
	}
}
