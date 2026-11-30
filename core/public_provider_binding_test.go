package core

import (
	"testing"

	"enkv.sh/core/contract"
	"enkv.sh/core/testsupport/providercell"
)

// full_only: false
func TestPublicConfigurationRejectsMixedProviderHooksBeforeCallbacks(t *testing.T) {
	for _, unknown := range []bool{false, true} {
		name := "mixed-hooks"
		if unknown {
			name = "unknown-code"
		}
		t.Run(name, func(t *testing.T) {
			input := publicConfigurationFixture(t)
			selected := providercell.Contracts(input.Store.Provider.Value)
			bound := selected
			if unknown {
				input.Store.Provider.Value = 255
				input.Authority.Signing.Provider.Value = 255
				for i := range input.Recipients.Value {
					input.Recipients.Value[i].Encryption.Provider.Value = 255
				}
			} else {
				bound.Trust = contract.Hash([]byte("foreign trust interpretation"))
			}
			calls := 0
			checks, err := contract.NewProviderChecks(bound, func(contract.KMSBinding, contract.KMSBinding) (contract.KMSIdentityPair, error) {
				calls++
				return contract.KMSIdentityPair{}, contract.ErrRecord
			}, func(string) bool { calls++; return true }, contract.StoreCodec{
				ValidateLocation:   func(contract.StoreLocation) bool { calls++; return true },
				MatchConfiguration: func(contract.StoreLocation, contract.StoreConfiguration) bool { calls++; return true },
				DecodeConfiguration: func(contract.StoreConfiguration) (contract.StoreLocation, bool) {
					calls++
					return contract.StoreLocation{}, false
				},
			}, func(string, bool) bool { calls++; return true })
			if err != nil {
				t.Fatal(err)
			}
			validate := NewPublicConfigurationValidator(func(contract.Family) (contract.ProviderContracts, contract.ProviderChecks) { return selected, checks }, nil)
			result := validate.Validate(t.Context(), input)
			if result.Valid || !result.DiagnosticsComplete || calls != 0 {
				t.Fatal("mixed public provider hooks reached verifier", result.Valid, result.DiagnosticsComplete, calls)
			}
			found := false
			for _, d := range result.Diagnostics {
				if len(d.Path) == 1 && d.Path[0] == contract.FieldProvider && d.Reason == contract.ReasonUnsupportedProfile {
					found = true
				}
			}
			if !found {
				t.Fatal("mixed selection lacks unsupported provider diagnostic", result.Diagnostics)
			}
		})
	}
}
