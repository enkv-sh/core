package compositionfull

import (
	"testing"

	"enkv.sh/core/contract"
)

func compiledProviderFixture(t *testing.T, code contract.Family, calls *int) compiledStateProvider {
	t.Helper()
	id := func(kind contract.ProviderContractKind) contract.ID {
		v, err := contract.ProviderContractID(kind, "registry-fixture-"+string(rune(code)), 1)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	p := contract.ProviderContracts{Code: code, Store: id(contract.StoreContract), Trust: id(contract.TrustContract), KMS: id(contract.KMSContract)}
	return compiledProviderWithContracts(t, p, calls)
}

func compiledProviderWithContracts(t *testing.T, p contract.ProviderContracts, calls *int) compiledStateProvider {
	t.Helper()
	checks, err := contract.NewProviderChecks(p, func(contract.KMSBinding, contract.KMSBinding) (contract.KMSIdentityPair, error) {
		*calls++
		return contract.KMSIdentityPair{}, contract.ErrRecord
	}, func(string) bool { *calls++; return true }, contract.StoreCodec{
		ValidateLocation:   func(contract.StoreLocation) bool { *calls++; return true },
		MatchConfiguration: func(contract.StoreLocation, contract.StoreConfiguration) bool { *calls++; return true },
		DecodeConfiguration: func(contract.StoreConfiguration) (contract.StoreLocation, bool) {
			*calls++
			return contract.StoreLocation{}, false
		},
	}, func(string, bool) bool { *calls++; return true })
	if err != nil {
		t.Fatal(err)
	}
	return compiledStateProvider{contracts: p, checks: checks}
}

// full_only: false
func TestCompiledProviderSelectionRejectsWholeInvalidRegistryBeforeCallbacks(t *testing.T) {
	calls := 0
	a, b := compiledProviderFixture(t, 112, &calls), compiledProviderFixture(t, 113, &calls)
	if selectStateProvider([]compiledStateProvider{a, b}, a.contracts.Code) != a || !anyStateProviderSelectorValid([]compiledStateProvider{a, b}, "local-selector", true) || calls != 1 {
		t.Fatal("valid registry was not usable", calls)
	}
	shared := b.contracts
	shared.KMS = a.contracts.KMS
	crossRole := b.contracts
	crossRole.Store = a.contracts.Trust
	mixed := b
	mixed.checks = a.checks
	sameCode := b.contracts
	sameCode.Code = a.contracts.Code
	for _, test := range []struct {
		name    string
		entries []compiledStateProvider
	}{
		{"empty", nil},
		{"duplicate-identical-row", []compiledStateProvider{a, a}},
		{"duplicate-code", []compiledStateProvider{a, compiledProviderWithContracts(t, sameCode, &calls)}},
		{"same-role-conflict", []compiledStateProvider{a, compiledProviderWithContracts(t, shared, &calls)}},
		{"cross-role-conflict", []compiledStateProvider{a, compiledProviderWithContracts(t, crossRole, &calls)}},
		{"mixed-hooks", []compiledStateProvider{a, mixed}},
		{"missing-hooks", []compiledStateProvider{a, {contracts: b.contracts}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			calls = 0
			if validStateProviders(test.entries) || selectStateProvider(test.entries, a.contracts.Code) != (compiledStateProvider{}) || anyStateProviderSelectorValid(test.entries, "local-selector", true) || calls != 0 {
				t.Fatal("invalid registry reached selected or Any verifier", calls)
			}
		})
	}
	for _, code := range []contract.Family{0, 114, 255} {
		calls = 0
		if selectStateProvider([]compiledStateProvider{a, b}, code) != (compiledStateProvider{}) || calls != 0 {
			t.Fatal("unknown code reached verifier", code, calls)
		}
	}
}

// full_only: false
func TestActualCompiledProviderSelectionBindsHooks(t *testing.T) {
	entries := compiledStateProviders()
	if !validStateProviders(entries) {
		t.Fatal("actual compiled registry invalid")
	}
	for _, entry := range entries {
		p, c := publicProviderSelection(entry.contracts.Code)
		if p != entry.contracts || !c.Matches(p) {
			t.Fatal("public selection detached hooks")
		}
	}
	if p, c := publicProviderSelection(255); p != (contract.ProviderContracts{}) || c.Valid() {
		t.Fatal("unknown provider selected")
	}
	if AnyPublicKeySelectorValid("not-a-qualified-provider-selector", true) {
		t.Fatal("Any selector accepted unknown grammar")
	}
}
