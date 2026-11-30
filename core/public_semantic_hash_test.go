package core

import (
	"encoding/hex"
	"testing"
	"time"

	"enkv.sh/core/contract"
)

// full_only: false
func TestReaderOperationIdentityUsesSelectedConstruction(t *testing.T) {
	d := contract.Descriptor{Family: 7, Contracts: contract.ProviderContracts{
		Code: 7, Store: contract.ID{13}, Trust: contract.ID{14}, KMS: contract.ID{15},
	}, Identity: contract.ID{10}, Coordinate: contract.ID{11}, NonBody: contract.ID{12}, Prefix: "root", HeadKey: "root/HEAD"}
	a := readerAdmission{operation: contract.ReaderCompareOperation, request: contract.ID{1}, domain: contract.ID{2},
		basis: readerPublicBasis{digest: contract.ID{3}}, interpretation: contract.ID{4}, trustInterpretation: contract.ID{5},
		compatibility: contract.ID{6}, cryptoSupport: contract.ID{7}, store: d, deadline: time.Unix(0, 42)}
	digest := func() contract.ID { return readerOperationID(a, contract.ID{8}, contract.ID{9}) }
	got := digest()
	const want = "87c9d23d941d451f301adf2a402a803b3dfff69e1a61a389b2f825443a52097f"
	if hex.EncodeToString(got[:]) != want {
		t.Fatalf("Reader operation digest = %x, want %s", got, want)
	}
	a.store.NonBody[1] = 1
	if digest() == got {
		t.Fatal("different request commitment reused Reader operation ID")
	}

	// Binding the compiled verifier to these same admitted facts is a local step.
	// Each selected assembly runs this assertion with its own real verifier.
	checked := 0
	for _, family := range []contract.Family{contract.AWS, contract.GCP} {
		contracts, checks := testPublicProviderSelection(family)
		if !checks.Valid() {
			continue
		}
		a.store = d
		a.store.Family, a.store.Contracts = family, contracts
		before := digest()
		a.store.Checks = checks
		if !a.store.Valid() || digest() != before {
			t.Fatal("installing compiled provider checks changed Reader operation ID", family)
		}
		checked++
	}
	if checked == 0 {
		t.Fatal("no selected provider exercised")
	}
}
