package core

import (
	"enkv.sh/core/contract"
	"enkv.sh/core/testsupport/providercell"
	"enkv.sh/core/testsupport/qualifiedcell"
)

func testPublicProviderSelection(code contract.Family) (contract.ProviderContracts, contract.ProviderChecks) {
	return providercell.Contracts(code), qualifiedcell.Checks(code)
}

func testPublicKeySelectorValid(code contract.Family, selector string, signing bool) bool {
	_, checks := testPublicProviderSelection(code)
	return checks.AcceptsKeySelector(selector, signing)
}
