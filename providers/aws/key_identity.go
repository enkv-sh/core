package awsprovider

import (
	"encoding/binary"
	awskeyselector "enkv.sh/providers/aws/keyselector"
	"strings"

	"enkv.sh/core/contract"
)

func keyIdentity(label string, fields ...[]byte) contract.ID {
	b := append([]byte(label), 0)
	for _, field := range fields {
		b = binary.BigEndian.AppendUint32(b, uint32(len(field)))
		b = append(b, field...)
	}
	return contract.Hash(b)
}

func kmsIdentity(binding contract.KMSBinding) (contract.KMSIdentityFacts, error) {
	selector, ok := awskeyselector.Parse(binding.KeySelector, false)
	digest, _ := contract.PublicBindingDigest(binding)
	inputDigest, err := contract.KMSIdentityInputDigest(binding)
	if !ok || err != nil || binding.Provider != contract.AWS || !regionPattern.MatchString(selector.Region) || strings.HasPrefix(selector.Region, "cn-") {
		return contract.KMSIdentityFacts{}, ErrConstruction
	}
	selected := Contracts().KMS
	// Regional replicas of one MRK have the same account/key identity.
	parent := keyIdentity("ENKV/AWS/KMS-PARENT/v1", selected[:], []byte(selector.Account), []byte(selector.Key))
	return contract.KMSIdentityFacts{ContractID: selected, RuleID: keyIdentity("ENKV/AWS/KMS-IDENTITY-RULE/v1", selected[:]),
		IdentityInputDigest: inputDigest, BindingDigest: digest, ParentID: parent, MaterialID: keyIdentity("ENKV/AWS/KMS-MATERIAL/v1", selected[:], binding.Fingerprint[:])}, nil
}

func DecodeKMSIdentities(a, b contract.KMSBinding) (contract.KMSIdentityPair, error) {
	left, err := kmsIdentity(a)
	if err != nil {
		return contract.KMSIdentityPair{}, err
	}
	right, err := kmsIdentity(b)
	if err != nil {
		return contract.KMSIdentityPair{}, err
	}
	return contract.KMSIdentityPair{Left: left, Right: right, Comparable: true}, nil
}

func qualificationFacts(binding contract.KMSBinding) (contract.KeyQualificationFacts, error) {
	identity, err := kmsIdentity(binding)
	if err != nil {
		return contract.KeyQualificationFacts{}, err
	}
	return contract.KeyQualificationFacts{Identity: identity,
		Generation:  keyIdentity("ENKV/AWS/KMS-GENERATION/v1", identity.ContractID[:], []byte(binding.KeySelector)),
		Fingerprint: binding.Fingerprint, WrapProfile: binding.WrapProfile, ProtectionClass: binding.ProtectionClass}, nil
}

func (*KeyAccess) QualificationProfile() contract.KeyQualificationProfile {
	return contract.KeyQualificationProfile{ContractID: Contracts().KMS, PublicReadLimit: 2}
}

func (*KeyAccess) DecodeKMSIdentities(a, b contract.KMSBinding) (contract.KMSIdentityPair, error) {
	return DecodeKMSIdentities(a, b)
}

func (*PublicEncryptionQualifier) QualificationProfile() contract.KeyQualificationProfile {
	return contract.KeyQualificationProfile{ContractID: Contracts().KMS, PublicReadLimit: 2}
}
