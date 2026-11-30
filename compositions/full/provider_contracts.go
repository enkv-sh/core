package compositionfull

import "enkv.sh/core/contract"

type compiledStateProvider struct {
	contracts contract.ProviderContracts
	checks    contract.ProviderChecks
}

func selectedStateProvider(code contract.Family) compiledStateProvider {
	return selectStateProvider(compiledStateProviders(), code)
}

func validStateProviders(providers []compiledStateProvider) bool {
	if len(providers) == 0 || len(providers) > 255 {
		return false
	}
	var used [256]bool
	semantics := make(map[contract.ID]bool, 3*len(providers))
	for _, p := range providers {
		if !p.checks.Matches(p.contracts) || used[p.contracts.Code] {
			return false
		}
		used[p.contracts.Code] = true
		for _, id := range []contract.ID{p.contracts.Store, p.contracts.Trust, p.contracts.KMS} {
			if semantics[id] {
				return false
			}
			semantics[id] = true
		}
	}
	return true
}

func selectStateProvider(providers []compiledStateProvider, code contract.Family) compiledStateProvider {
	if code == 0 || !validStateProviders(providers) {
		return compiledStateProvider{}
	}
	for _, p := range providers {
		if p.contracts.Code == code {
			return p
		}
	}
	return compiledStateProvider{}
}

func stateProviderContracts(code contract.Family) contract.ProviderContracts {
	return selectedStateProvider(code).contracts
}
func stateProviderChecks(code contract.Family) contract.ProviderChecks {
	return selectedStateProvider(code).checks
}

func publicProviderSelection(code contract.Family) (contract.ProviderContracts, contract.ProviderChecks) {
	selected := selectedStateProvider(code)
	return selected.contracts, selected.checks
}
func PublicKeySelectorValid(code contract.Family, selector string, signing bool) bool {
	return stateProviderChecks(code).AcceptsKeySelector(selector, signing)
}
func AnyPublicKeySelectorValid(selector string, signing bool) bool {
	return anyStateProviderSelectorValid(compiledStateProviders(), selector, signing)
}

func anyStateProviderSelectorValid(providers []compiledStateProvider, selector string, signing bool) bool {
	if !validStateProviders(providers) {
		return false
	}
	for _, entry := range providers {
		if entry.checks.AcceptsKeySelector(selector, signing) {
			return true
		}
	}
	return false
}
