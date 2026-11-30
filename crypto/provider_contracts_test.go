package crypto

import (
	"enkv.sh/core/contract"
	"enkv.sh/core/testsupport/providercell"
)

func testProviderContracts(family contract.Family) contract.ProviderContracts {
	return providercell.Contracts(family)
}

func testQualificationProfile(family contract.Family) contract.KeyQualificationProfile {
	limit := uint32(2)
	if family == contract.GCP {
		limit = 3
	}
	return contract.KeyQualificationProfile{ContractID: testProviderContracts(family).KMS, PublicReadLimit: limit}
}

func testQualificationFacts(binding contract.KMSBinding) contract.KeyQualificationFacts {
	selected := testProviderContracts(binding.Provider).KMS
	digest, _ := contract.PublicBindingDigest(binding)
	inputDigest, _ := contract.KMSIdentityInputDigest(binding)
	return contract.KeyQualificationFacts{Identity: contract.KMSIdentityFacts{ContractID: selected, RuleID: contract.Hash([]byte("synthetic qualified key identity/v1")), IdentityInputDigest: inputDigest, BindingDigest: digest, ParentID: contract.Hash([]byte(binding.KeySelector)), MaterialID: binding.Fingerprint}, Generation: contract.Hash([]byte(binding.KeySelector)), Fingerprint: binding.Fingerprint, WrapProfile: binding.WrapProfile, ProtectionClass: binding.ProtectionClass}
}

func (a *testKeyAccess) DecodeKMSIdentities(left, right contract.KMSBinding) (contract.KMSIdentityPair, error) {
	return contract.KMSIdentityPair{Left: testQualificationFacts(left).Identity, Right: testQualificationFacts(right).Identity, Comparable: true}, nil
}
