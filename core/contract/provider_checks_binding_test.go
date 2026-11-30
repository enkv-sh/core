package contract

import "testing"

func providerChecksFixture(t *testing.T, p ProviderContracts, calls *int) ProviderChecks {
	t.Helper()
	called := func() { *calls++ }
	checks, err := NewProviderChecks(p, func(KMSBinding, KMSBinding) (KMSIdentityPair, error) {
		called()
		return KMSIdentityPair{}, ErrRecord
	}, func(string) bool { called(); return true }, StoreCodec{
		ValidateLocation:   func(StoreLocation) bool { called(); return true },
		MatchConfiguration: func(StoreLocation, StoreConfiguration) bool { called(); return true },
		DecodeConfiguration: func(StoreConfiguration) (StoreLocation, bool) {
			called()
			return StoreLocation{Provider: p.Code, Location: "local", PrefixBeforeHEAD: "fixture"}, true
		},
	}, func(string, bool) bool { called(); return true })
	if err != nil {
		t.Fatal(err)
	}
	return checks
}

// full_only: false
func TestProviderChecksRejectMixedContractAdmission(t *testing.T) {
	p := testCellContracts()
	q := p
	q.Code++
	q.Store, q.Trust, q.KMS = Hash([]byte("other store")), Hash([]byte("other trust")), Hash([]byte("other kms"))
	calls := 0
	checks := providerChecksFixture(t, q, &calls)
	d := Descriptor{Contracts: p, Checks: checks, Family: p.Code, Identity: Hash([]byte("store")), Coordinate: Hash([]byte("coordinate")), NonBody: Hash([]byte("request")), Prefix: "fixture", HeadKey: "fixture/HEAD"}
	t.Run("descriptor", func(t *testing.T) {
		if d.Valid() {
			t.Fatal("mixed provider checks admitted descriptor")
		}
	})
	t.Run("location", func(t *testing.T) {
		calls = 0
		if StoreLocationValid(StoreLocation{Contracts: p, Checks: checks, Provider: p.Code, Location: "local"}) || calls != 0 {
			t.Fatal("mixed provider checks reached location verifier", calls)
		}
	})
	t.Run("descriptor-token", func(t *testing.T) {
		calls = 0
		if d.AcceptsToken(Token{Family: p.Code, Value: "opaque"}) || calls != 0 {
			t.Fatal("mixed descriptor reached token verifier", calls)
		}
	})
	t.Run("read-profile", func(t *testing.T) {
		control := CurrentControl{CurrentControlFields: CurrentControlFields{Provider: p.Code, CompatibilityID: CompatibilityID(), CryptoSupportID: p.CryptoSupportID(), TrustInterpretationID: p.TrustInterpretationID()}, NormalSigning: PublicSigningBinding{Binding: BindingSubject{Interpretation: p.InterpretationID()}}}
		if _, ok := d.ReadProfile(control); ok {
			t.Fatal("mixed checks admitted read profile")
		}
	})
}

// full_only: false
func TestProviderChecksRejectForeignHelperArgumentsBeforeCallbacks(t *testing.T) {
	p := testCellContracts()
	calls := 0
	checks := providerChecksFixture(t, p, &calls)
	a, b := KMSBinding{Provider: p.Code, KeySelector: "a", Fingerprint: Hash([]byte("a"))}, KMSBinding{Provider: p.Code, KeySelector: "b", Fingerprint: Hash([]byte("b"))}
	t.Run("token-code", func(t *testing.T) {
		calls = 0
		if checks.AcceptsToken(p.Code+1, Token{Family: p.Code + 1, Value: "opaque"}) || calls != 0 {
			t.Fatal("foreign code reached token verifier", calls)
		}
	})
	t.Run("kms-contract", func(t *testing.T) {
		calls = 0
		checks.IndependentKeys(a, b, Hash([]byte("foreign kms")))
		checks.IndependentPublicKeys(a, b, Hash([]byte("foreign kms")))
		if calls != 0 {
			t.Fatal("foreign contract reached KMS decoder", calls)
		}
	})
	t.Run("kms-code", func(t *testing.T) {
		calls = 0
		a, b := a, b
		a.Provider++
		b.Provider++
		checks.IndependentKeys(a, b, p.KMS)
		checks.IndependentPublicKeys(a, b, p.KMS)
		if calls != 0 {
			t.Fatal("foreign provider reached KMS decoder", calls)
		}
	})
	t.Run("store-contract", func(t *testing.T) {
		calls = 0
		_, ok := checks.DecodeStoreConfiguration(StoreConfiguration{Provider: p.Code, ConstructionProfile: StoreConstructionProfile, StoreContractID: Hash([]byte("foreign store")), DomainID: Hash([]byte("domain")), Location: "local"})
		if ok || calls != 0 {
			t.Fatal("foreign Store contract reached decoder", calls)
		}
	})
	t.Run("store-match", func(t *testing.T) {
		location := StoreLocation{Provider: p.Code, Contracts: p, Checks: checks, Location: "local"}
		for _, selected := range []StoreConfiguration{
			{Provider: p.Code, ConstructionProfile: StoreConstructionProfile, StoreContractID: Hash([]byte("foreign store")), DomainID: Hash([]byte("domain")), Location: "local"},
			{Provider: p.Code + 1, ConstructionProfile: StoreConstructionProfile, StoreContractID: p.Store, DomainID: Hash([]byte("domain")), Location: "local"},
		} {
			calls = 0
			if checks.MatchStoreConfiguration(location, selected) || calls != 0 {
				t.Fatal("foreign Store reached match callback", calls)
			}
		}
	})

}

// full_only: false
func TestProviderChecksBindCompleteImmutableTuple(t *testing.T) {
	p := testCellContracts()
	calls := 0
	checks := providerChecksFixture(t, p, &calls)
	if !checks.Matches(p) {
		t.Fatal("selected tuple refused")
	}
	for _, change := range []struct {
		name   string
		mutate func(*ProviderContracts)
	}{
		{"code", func(v *ProviderContracts) { v.Code++ }},
		{"store", func(v *ProviderContracts) { v.Store = Hash([]byte("changed Store")) }},
		{"trust", func(v *ProviderContracts) { v.Trust = Hash([]byte("changed Trust")) }},
		{"kms", func(v *ProviderContracts) { v.KMS = Hash([]byte("changed KMS")) }},
	} {
		t.Run(change.name, func(t *testing.T) {
			v := p
			change.mutate(&v)
			if checks.Matches(v) {
				t.Fatal("changed tuple accepted")
			}
		})
	}
	control := CurrentControl{CurrentControlFields: CurrentControlFields{Provider: p.Code, CompatibilityID: CompatibilityID(), CryptoSupportID: p.CryptoSupportID(), TrustInterpretationID: p.TrustInterpretationID()}, NormalSigning: PublicSigningBinding{Binding: BindingSubject{Interpretation: p.InterpretationID()}}}
	descriptor := Descriptor{Contracts: p, Checks: checks, Family: p.Code}
	profile, ok := descriptor.ReadProfile(control)
	compatibility, support, cryptoOK := profile.CryptoIDs(p)
	if !ok || !cryptoOK || compatibility != CompatibilityID() || support != p.CryptoSupportID() {
		t.Fatal("current read profile refused selected provider")
	}
	for _, change := range []struct {
		name   string
		mutate func(*CurrentControl)
	}{
		{"provider", func(v *CurrentControl) { v.Provider++ }},
		{"compatibility", func(v *CurrentControl) { v.CompatibilityID = Hash([]byte("foreign compatibility")) }},
		{"crypto-support", func(v *CurrentControl) { v.CryptoSupportID = Hash([]byte("foreign crypto")) }},
		{"trust-interpretation", func(v *CurrentControl) { v.TrustInterpretationID = Hash([]byte("foreign trust interpretation")) }},
		{"interpretation", func(v *CurrentControl) {
			v.NormalSigning.Binding.Interpretation = Hash([]byte("foreign interpretation"))
		}},
	} {
		t.Run("read-profile-"+change.name, func(t *testing.T) {
			v := control
			change.mutate(&v)
			if _, ok := descriptor.ReadProfile(v); ok {
				t.Fatal("foreign meaning admitted by current read profile")
			}
		})
	}
	foreign := p
	foreign.KMS = Hash([]byte("foreign selected kms"))
	if _, _, ok := profile.CryptoIDs(foreign); ok {
		t.Fatal("read profile used by foreign provider tuple")
	}
	if _, _, ok := (ReadProfile{}).CryptoIDs(ProviderContracts{}); ok {
		t.Fatal("empty profile admitted invalid provider")
	}
	original := p
	p.Store = Hash([]byte("mutated caller copy"))
	if !checks.Matches(original) || checks.Matches(p) || calls != 0 {
		t.Fatal("caller changed bound tuple or matching invoked verifier", calls)
	}
	for _, invalid := range []ProviderContracts{{}, {Code: 1, Store: original.Store, Trust: original.Store, KMS: original.KMS}} {
		if _, err := NewProviderChecks(invalid, checks.entry.kms, checks.entry.token, checks.entry.store, checks.entry.selector); err == nil {
			t.Fatal("invalid tuple accepted by constructor")
		}
	}
}
