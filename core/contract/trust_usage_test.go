package contract

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

// full_only: false
func TestTrustUsageIndependentWireAndScope(t *testing.T) {
	fill := func(b byte) ID {
		var id ID
		for i := range id {
			id[i] = b
		}
		return id
	}
	trust, _ := hex.DecodeString("1b1e12af37d79079c3e531a11b6a0659bf402289b44c60558ef3e48714a63b19")
	var selected ID
	copy(selected[:], trust)
	scope := TrustUsageScope{CorrelationID: fill(1), BindingDigest: fill(3), Role: 1,
		SubjectKind: 1, SubjectID: fill(4), ContractID: selected, Operation: TrustPublicQualification}
	scope.RequestDigest = scope.QualificationDigest()
	if hex.EncodeToString(scope.RequestDigest[:]) != "f3d31b9b072a6bd4028683f3d422f53dc737a85e10b0c6ab98243c7e93d2d0fb" {
		t.Fatal("qualification digest differs from independently packed vector")
	}
	record := TrustUsageRecord{Scope: scope, Uses: []TrustUse{{Kind: TrustPublicKeyRead, Counts: UseCounts{Completed: 2}}}}
	wire, err := EncodeTrustUsageRecord(record)
	want, _ := hex.DecodeString("00010101010101010101010101010101010101010101010101010101010101010101f3d31b9b072a6bd4028683f3d422f53dc737a85e10b0c6ab98243c7e93d2d0fb0303030303030303030303030303030303030303030303030303030303030303010104040404040404040404040404040404040404040404040404040404040404041b1e12af37d79079c3e531a11b6a0659bf402289b44c60558ef3e48714a63b190100010100000002000000000000000000000000")
	if err != nil || !bytes.Equal(wire, want) || len(wire) != 184 {
		t.Fatal("usage wire differs", err, len(wire))
	}
	if got := sha256.Sum256(wire); hex.EncodeToString(got[:]) != "009bb82fecec00c38186bb0074b0b4c5834c5e91dc6fc083b1b242799346b680" {
		t.Fatal("usage digest differs")
	}
	profile := TrustUsageProfile{ContractID: selected, PublicReadLimit: 2, SigningLimit: 1}
	if err := ValidateTrustUsage(scope, profile, record, true); err != nil {
		t.Fatal(err)
	}
	for _, mutation := range []func(*TrustUsageRecord){
		func(r *TrustUsageRecord) { r.Scope.CorrelationID = fill(9) },
		func(r *TrustUsageRecord) { r.Scope.ContractID = fill(9) },
		func(r *TrustUsageRecord) { r.Scope.SubjectID = fill(9) },
		func(r *TrustUsageRecord) { r.Uses[0].Counts.Unknown = 1 },
		func(r *TrustUsageRecord) { r.Uses[0].Counts.Completed = 3 },
		func(r *TrustUsageRecord) { r.Uses[0].Kind = TrustPrivateSigning },
	} {
		bad := record
		bad.Uses = append([]TrustUse(nil), record.Uses...)
		mutation(&bad)
		if ValidateTrustUsage(scope, profile, bad, true) == nil {
			t.Fatal("accepted foreign scope, excess use or private operation")
		}
	}
	for n := 0; n < len(wire); n++ {
		if _, err := DecodeTrustUsageRecord(wire[:n]); err == nil {
			t.Fatal("accepted truncated usage", n)
		}
	}
	if _, err := DecodeTrustUsageRecord(append(wire, 0)); err == nil {
		t.Fatal("accepted trailing byte")
	}
}

// full_only: false
func TestTrustUsageSigningPreservesUnknownAndOrderedKinds(t *testing.T) {
	id := func(b byte) ID {
		var v ID
		for i := range v {
			v[i] = b
		}
		return v
	}
	scope := TrustUsageScope{CorrelationID: id(1), RequestDigest: id(2), BindingDigest: id(3), SubjectID: id(4), ContractID: id(5), Role: 1, SubjectKind: 1, Operation: TrustSigning, SigningPurpose: LifecyclePurpose}
	profile := TrustUsageProfile{ContractID: id(5), PublicReadLimit: 2, SigningLimit: 1, SigningPublicReads: true}
	record := TrustUsageRecord{Scope: scope, Uses: []TrustUse{{Kind: TrustPublicKeyRead}, {Kind: TrustPrivateSigning, Counts: UseCounts{Unknown: 1}}}}
	wire, err := EncodeTrustUsageRecord(record)
	if err != nil || len(wire) != 201 {
		t.Fatal("two-kind framing", err, len(wire))
	}
	decoded, err := DecodeTrustUsageRecord(wire)
	if err != nil || ValidateTrustUsage(scope, profile, decoded, false) != nil {
		t.Fatal("lost failed-call accounting", err)
	}
	if ValidateTrustUsage(scope, profile, decoded, true) == nil {
		t.Fatal("unknown signing became success")
	}
	decoded.Uses[0], decoded.Uses[1] = decoded.Uses[1], decoded.Uses[0]
	if _, err := EncodeTrustUsageRecord(decoded); err == nil {
		t.Fatal("accepted reordered use kinds")
	}
	profile.SigningPublicReads = false
	if ValidateTrustUsage(scope, profile, record, false) == nil {
		t.Fatal("unadmitted public read kind")
	}
}
