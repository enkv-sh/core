package compositiongcp

import (
	"enkv.sh/core/contract"
	provider "enkv.sh/providers/gcp"
)

func testPublicProviderSelection(code contract.Family) (contract.ProviderContracts, contract.ProviderChecks) {
	if code != contract.GCP {
		return contract.ProviderContracts{}, contract.ProviderChecks{}
	}
	return provider.Contracts(), provider.Checks()
}
