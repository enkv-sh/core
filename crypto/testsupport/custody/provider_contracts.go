package custody

import (
	"enkv.sh/core/contract"
	"enkv.sh/core/testsupport/providercell"
)

func ProviderContracts(family contract.Family) contract.ProviderContracts {
	return providercell.Contracts(family)
}

func qualificationProfile(family contract.Family) contract.KeyQualificationProfile {
	limit := uint32(2)
	if family == contract.GCP {
		limit = 3
	}
	return contract.KeyQualificationProfile{ContractID: ProviderContracts(family).KMS, PublicReadLimit: limit}
}

func qualificationFacts(binding contract.KMSBinding) contract.KeyQualificationFacts {
	selected := ProviderContracts(binding.Provider).KMS
	digest, _ := contract.PublicBindingDigest(binding)
	inputDigest, _ := contract.KMSIdentityInputDigest(binding)
	return contract.KeyQualificationFacts{Identity: contract.KMSIdentityFacts{ContractID: selected, RuleID: contract.Hash([]byte("synthetic qualified key identity/v1")), IdentityInputDigest: inputDigest, BindingDigest: digest, ParentID: contract.Hash([]byte(binding.KeySelector)), MaterialID: binding.Fingerprint}, Generation: contract.Hash([]byte(binding.KeySelector)), Fingerprint: binding.Fingerprint, WrapProfile: binding.WrapProfile, ProtectionClass: binding.ProtectionClass}
}

func (r *keyRoute) DecodeKMSIdentities(left, right contract.KMSBinding) (contract.KMSIdentityPair, error) {
	return contract.KMSIdentityPair{Left: qualificationFacts(left).Identity, Right: qualificationFacts(right).Identity, Comparable: true}, nil
}
