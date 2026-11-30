package providercell_test

import (
	"encoding/hex"
	"testing"

	"enkv.sh/core/contract"
	"enkv.sh/core/testsupport/providercell"
)

// Independent pins hash the v1 label, one-byte kind, blob32 namespace and
// big-endian revision 1, without using the fixture's contract constructor.
// full_only: false
func TestFixtureContractsKeepProviderNamespaces(t *testing.T) {
	for _, row := range []struct {
		family            contract.Family
		store, trust, kms string
	}{
		{contract.AWS, "9ec0f250eae0b8ae447a6d970911e2d219060c078d62184f1630f4b0a6a65b29", "c888114b8e7e9a65db3d3a0d52a1a49121fea0dca4fdb998a7bdcc9066e6da43", "889e24c7a15b0372c8dab502c84636d06e01701546ff6c453cb9ffd71c194ee2"},
		{contract.GCP, "27d53be93fc6b18fd6807871d3613dab0c0cb4a6f3abbd51a4616b9321dc1b34", "c21f48777f91e45cc61623df4da1bd88f7ab91408177add6d666a0318501bfe8", "bae6372f32ca0e36017edcd42dc4c675dc2d3f77134edf845c9201814559b44e"},
	} {
		got := providercell.Contracts(row.family)
		if got.Code != row.family || !got.Valid() || hex.EncodeToString(got.Store[:]) != row.store || hex.EncodeToString(got.Trust[:]) != row.trust || hex.EncodeToString(got.KMS[:]) != row.kms {
			t.Fatal("fixture selected another provider contract", row.family)
		}
	}
	for _, family := range []contract.Family{0, 3, 112, 255} {
		if got := providercell.Contracts(family); got != (contract.ProviderContracts{}) {
			t.Fatal("fixture assigned a built-in contract to an unknown provider", family)
		}
	}
}
