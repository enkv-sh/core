package contract

import (
	"encoding/hex"
	"testing"
)

func testCellContracts() ProviderContracts {
	makeID := func(kind ProviderContractKind) ID {
		id, err := ProviderContractID(kind, "local-test", 1)
		if err != nil {
			panic(err)
		}
		return id
	}
	return ProviderContracts{Code: 112, Store: makeID(StoreContract), Trust: makeID(TrustContract), KMS: makeID(KMSContract)}
}

// full_only: false
func TestSelectedProviderContractVectors(t *testing.T) {
	p := testCellContracts()
	var s, k ID
	for i := range s {
		s[i], k[i] = 3, 4
	}
	cell, err := p.CellID(s, k)
	if err != nil {
		t.Fatal(err)
	}
	// Independent big-endian encodings and SHA-256 vectors from the provider contract specification.
	for _, v := range []struct {
		name string
		id   ID
		hex  string
	}{
		{"compatibility", CompatibilityID(), "0392f771eb6a0a1e3d69097af9672c34a33271ba9a4d180804e41f9c4c8648e0"},
		{"store", p.Store, "84b8bad4aa3b40bf634c70501c554fac0c96a7da226fdfbebab9298ccfedc8aa"},
		{"trust", p.Trust, "1b1e12af37d79079c3e531a11b6a0659bf402289b44c60558ef3e48714a63b19"},
		{"kms", p.KMS, "2566fe5cbdff6863d38cae09f621fac3a1a5c34a1468f9eae57b45f29520141e"},
		{"crypto", p.CryptoSupportID(), "24b1764a4cf1072b8e835328a6f113c0c913bc31f2489c1789139228263b59bf"},
		{"signing", p.TrustInterpretationID(), "6f78aa2297aae5b789d996c5a74805933fb2facb3accfc58310864edcfc5668a"},
		{"state", p.InterpretationID(), "9f853e7bf9be21f67c1396ae45e85dbb6f174ade32768ab4308ad5b65b37cbd3"},
		{"cell", cell, "3768adf4c14cbc59660337fd92d9b228b8010e3931d16fcfd545163105019ed9"},
	} {
		if hex.EncodeToString(v.id[:]) != v.hex {
			t.Errorf("%s %x, want %s", v.name, v.id, v.hex)
		}
	}
	changed := p
	changed.KMS[0] ^= 1
	if changed.CryptoSupportID() == p.CryptoSupportID() || changed.InterpretationID() == p.InterpretationID() || changed.TrustInterpretationID() != p.TrustInterpretationID() {
		t.Fatal("KMS revision changed wrong scopes")
	}
}
