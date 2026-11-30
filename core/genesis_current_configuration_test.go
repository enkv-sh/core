package core

import (
	"context"
	"testing"

	"enkv.sh/core/contract"
)

func genesisFixtureAllocation(t testing.TB, d contract.GenesisDescriptorCore) *InitializationAllocation {
	t.Helper()
	ids := InitializationIDs{InitID: d.InitID, DomainID: d.DomainID, DescriptorArtifactID: d.DescriptorArtifactID, ManifestArtifactID: d.ManifestArtifactID, NormalSigning: InitializationSigningIDs{BindingID: d.NormalSigning.BindingID, ControlIncarnationID: d.NormalSigning.Binding.ControlIncarnationID}}
	for _, row := range d.Recipients {
		recipient := InitializationRecipientIDs{RecipientID: row.RecipientID, Encryption: InitializationEncryptionIDs{BindingID: row.CurrentBinding.BindingID, BindingIncarnationID: row.CurrentBinding.BindingIncarnationID}}
		if row.RecipientID == d.AuthorityRecipientID {
			ids.Authority = recipient
		} else {
			ids.Recipients = append(ids.Recipients, recipient)
		}
	}
	if !initializationIDsMatch(ids, d) {
		t.Fatal("allocation fixture differs")
	}
	return &InitializationAllocation{ids: ids}
}

// full_only: false
func TestNewGenesisRefusesReleasedStoreHelperBeforeEffects(t *testing.T) {
	t.Run("writer", func(t *testing.T) {
		admitted, store, trust, custody := observationGenesisFixtureWithConfiguration(t, true)
		if !admitted.valid(store, custody) || contract.Hash(mustGenesisFixtureConfiguration(t, store)) != admitted.prepared.descriptor.StoreID {
			t.Fatal("authentic released helper fixture refused as a readable source")
		}
		custody.reply = func(contract.CryptoRequest) contract.CryptoResponse {
			return contract.CryptoResponse{ResultCode: contract.CryptoCustodyUnavailable}
		}
		state, result := initialize(t.Context(), InitContext{admission: admitted}, store, trust, nil, custody)
		if state != nil || result.Outcome != AdmissionRefused || result.Reason != ConstructionMismatch || len(custody.calls) != 0 {
			t.Fatalf("legacy helper reached new-domain writer: outcome=%d reason=%d custody_calls=%d", result.Outcome, result.Reason, len(custody.calls))
		}
	})
	for _, mode := range []struct {
		name   string
		legacy bool
	}{{"initializer-admission", true}, {"current-initializer-admission", false}} {
		t.Run(mode.name, func(t *testing.T) {
			admitted, store, trust, custody := observationGenesisFixtureWithConfiguration(t, mode.legacy)
			d := admitted.prepared.descriptor
			calls := 0
			sink := func(context.Context, contract.ID, []byte) (contract.GenesisArtifactFact, error) {
				calls++
				return contract.GenesisArtifactFact{}, nil
			}
			engine, err := NewInstalledInitializer(genesisFixtureAllocation(t, d), InitializationInstallation{Descriptor: d, Store: store, Normal: trust, CompositionID: generatedVectorID(90), SetupDigest: generatedVectorID(91), PersistDescriptor: sink, PersistManifest: sink, AdmitCustody: func(context.Context, contract.CryptoQualifyInitKeysRequest) (contract.Crypto, func(), error) {
				calls++
				return custody, func() {}, nil
			}, CloseInstalled: func() {}})
			if (err == nil) != !mode.legacy || (engine != nil) != !mode.legacy || calls != 0 || len(custody.calls) != 0 {
				t.Fatalf("initializer current helper boundary: legacy=%t admitted=%t", mode.legacy, err == nil)
			}
		})
	}
	t.Run("current-observer", func(t *testing.T) {
		admitted, store, _, _ := observationGenesisFixtureWithConfiguration(t, false)
		if _, err := NewInstalledInitializationObserver(InitializationObservationInstallation{Descriptor: admitted.prepared.descriptorBytes, Manifest: admitted.prepared.manifestBytes, Store: store, CompositionID: generatedVectorID(90), CloseInstalled: func() {}}); err != nil {
			t.Fatal("current observer refused", err)
		}
	})
	t.Run("legacy-observer-refused", func(t *testing.T) {
		admitted, store, _, _ := observationGenesisFixtureWithConfiguration(t, true)
		if _, err := NewInstalledInitializationObserver(InitializationObservationInstallation{Descriptor: admitted.prepared.descriptorBytes, Manifest: admitted.prepared.manifestBytes, Store: store, CompositionID: generatedVectorID(90), CloseInstalled: func() {}}); err == nil {
			t.Fatal("legacy helper admitted as a current observer")
		}
	})
}

func mustGenesisFixtureConfiguration(t testing.TB, store *observationGenesisStore) []byte {
	t.Helper()
	body, err := contract.EncodeStoreConfiguration(store.configuration)
	if err != nil {
		t.Fatal(err)
	}
	return body
}
