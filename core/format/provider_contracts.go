package format

import "enkv.sh/core/contract"

// MatchesProvider checks current meanings against an independent compiled
// selection. The caller verifies the selected signatures and coordinate.
func (h Head) MatchesProvider(p contract.ProviderContracts, checks contract.ProviderChecks, c contract.CurrentControl) bool {
	if h.Core.Interpretation != c.NormalSigning.Binding.Interpretation {
		return false
	}
	descriptor := contract.Descriptor{Contracts: p, Checks: checks, Family: p.Code}
	return descriptor.ReadableState(c)
}

func (h Head) AcceptsProviderControl(d contract.Descriptor, c contract.ControlCore) bool {
	return h.MatchesProvider(d.Contracts, d.Checks, c.CurrentControl) && d.AcceptsControl(c)
}
