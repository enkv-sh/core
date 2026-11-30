package contract

import (
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"
)

// full_only: false
func TestRetiredSigningPurposeRefuses(t *testing.T) {
	if (SignRequest{purpose: Purpose(2), digest: Hash([]byte("retired subject"))}).Valid() {
		t.Fatal("retired purpose 2 accepted")
	}
}

// full_only: false
func TestTokenValidation(t *testing.T) {
	t.Run("valid", func(t *testing.T) {
		for _, tc := range []Token{{Family: 112, Value: string([]byte{0, 255})}, {Family: GCP, Value: strings.Repeat("x", 256)}, {Family: AWS, Value: "a"}} {
			wire, err := AppendToken(nil, tc)
			if err != nil || wire[0] != byte(tc.Family) || binary.BigEndian.Uint32(wire[1:5]) != uint32(len(tc.Value)) {
				t.Fatal("token framing", err)
			}
			parsed, n, err := ParseToken(wire)
			if err != nil || n != len(wire) || parsed != tc {
				t.Fatal("opaque token did not round trip", err)
			}
		}
	})
	for _, bad := range []Token{{Value: "v"}, {Family: 112}, {Family: 112, Value: strings.Repeat("x", 257)}} {
		wire := append([]byte{byte(bad.Family)}, binary.BigEndian.AppendUint32(nil, uint32(len(bad.Value)))...)
		wire = append(wire, bad.Value...)
		if _, _, err := ParseToken(wire); err == nil {
			t.Fatal("invalid token decoded")
		}
		if _, err := AppendToken(nil, bad); err == nil {
			t.Fatal("invalid token encoded")
		}
	}
}

// full_only: false
func TestClosedSigningSubjects(t *testing.T) {
	id := Hash([]byte("id"))
	b := BindingSubject{Domain: id, Coordinate: id, Store: id, Trust: id, PublicKey: id, Interpretation: id, ControlIncarnationID: id, Epoch: 1}
	r, err := NewBindingRequest(b)
	if err != nil {
		t.Fatal(err)
	}
	n := lifecycleFixture()
	s, err := NewLifecycleRequest(n)
	if err != nil {
		t.Fatal(err)
	}
	if r.Digest() == s.Digest() || r.Purpose() == s.Purpose() {
		t.Fatal("signing purposes collapsed")
	}
	if _, err := NewLifecycleRequest(LifecycleSubject{}); err == nil {
		t.Fatal("accepted empty subject")
	}
	if (SignRequest{}).Valid() {
		t.Fatal("zero request became signing authority")
	}
}

// full_only: false
func TestSigningRolePolicyCommitsAllAllowedPurposes(t *testing.T) {
	// These finite sets come from the Product purpose contracts. In particular,
	// normal generation, EndWork, publication and GC purposes are not optional.
	for role := uint8(0); role < 5; role++ {
		for purpose := 0; purpose < 256; purpose++ {
			want := false
			if role == 1 {
				want = purpose == 1 || purpose == 3 || purpose == 4 || purpose == 7 || purpose == 10 || purpose == 12 || purpose == 13 || purpose == 14 || purpose == 15 || purpose == 16 || purpose == 17
			}
			if role == 2 {
				want = purpose == 5 || purpose == 7 || purpose == 8 || purpose == 11 || purpose == 14
			}
			if SigningPurposeAllowed(role, Purpose(purpose)) != want {
				t.Fatalf("role=%d purpose=%d", role, purpose)
			}
		}
	}
	// SHA256 of the v9 domain, exact numeric purpose lists and the unchanged
	// finite support metadata. Derived with Python hashlib, not this owner.
	// The independent calculation reproduces the prior hash before adding
	// normal purpose 17. Recovery retains its exact finite purpose list.
	decoded, err := hex.DecodeString("c344b30a4b6b3e684e180ca25d7c515ac3278e179f56d53b08a8345122986886")
	if err != nil {
		t.Fatal(err)
	}
	var want ID
	copy(want[:], decoded)
	if Beta2StateIDs().TrustInterpretation != want {
		t.Fatalf("trust interpretation=%x want=%x", Beta2StateIDs().TrustInterpretation, want)
	}
}
