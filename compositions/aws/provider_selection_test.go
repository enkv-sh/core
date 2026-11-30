package compositionaws

import (
	"enkv.sh/core/contract"
	provider "enkv.sh/providers/aws"
)

func testPublicProviderSelection(code contract.Family) (contract.ProviderContracts, contract.ProviderChecks) {
	if code != contract.AWS {
		return contract.ProviderContracts{}, contract.ProviderChecks{}
	}
	return provider.Contracts(), provider.Checks()
}
