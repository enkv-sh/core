package gcp

import (
	"encoding/binary"
	gcpkeyselector "enkv.sh/providers/gcp/keyselector"
	"strconv"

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

func kmsIdentity(binding contract.KMSBinding) (contract.KMSIdentityFacts, gcpkeyselector.Selector, error) {
	selector, ok := gcpkeyselector.Parse(binding.KeySelector, false)
	digest, _ := contract.PublicBindingDigest(binding)
	inputDigest, err := contract.KMSIdentityInputDigest(binding)
	if !ok || err != nil || binding.Provider != contract.GCP || !regionPattern.MatchString(selector.Region) || !gcpkeyselector.ProjectValid(selector.Project) {
		return contract.KMSIdentityFacts{}, selector, ErrConstruction
	}
	if selector.Project[0] >= '0' && selector.Project[0] <= '9' {
		if n, err := strconv.ParseInt(selector.Project, 10, 64); err != nil || n <= 0 || strconv.FormatInt(n, 10) != selector.Project {
			return contract.KMSIdentityFacts{}, selector, ErrConstruction
		}
	}
	selected := Contracts().KMS
	parent := keyIdentity("ENKV/GCP/KMS-PARENT/v1", selected[:], []byte(selector.Project), []byte(selector.Region), []byte(selector.KeyRing), []byte(selector.Key))
	return contract.KMSIdentityFacts{ContractID: selected, RuleID: keyIdentity("ENKV/GCP/KMS-IDENTITY-RULE/v1", selected[:]),
		IdentityInputDigest: inputDigest, BindingDigest: digest, ParentID: parent, MaterialID: keyIdentity("ENKV/GCP/KMS-MATERIAL/v1", selected[:], binding.Fingerprint[:])}, selector, nil
}

func DecodeKMSIdentities(a, b contract.KMSBinding) (contract.KMSIdentityPair, error) {
	left, ap, err := kmsIdentity(a)
	if err != nil {
		return contract.KMSIdentityPair{}, err
	}
	right, bp, err := kmsIdentity(b)
	if err != nil {
		return contract.KMSIdentityPair{}, err
	}
	_, an := strconv.ParseInt(ap.Project, 10, 64)
	_, bn := strconv.ParseInt(bp.Project, 10, 64)
	ambiguous := ap.Region == bp.Region && ap.KeyRing == bp.KeyRing && ap.Key == bp.Key && (an == nil) != (bn == nil)
	return contract.KMSIdentityPair{Left: left, Right: right, Comparable: !ambiguous}, nil
}

func qualificationFacts(binding contract.KMSBinding) (contract.KeyQualificationFacts, error) {
	identity, _, err := kmsIdentity(binding)
	if err != nil {
		return contract.KeyQualificationFacts{}, err
	}
	return contract.KeyQualificationFacts{Identity: identity,
		Generation:  keyIdentity("ENKV/GCP/KMS-GENERATION/v1", identity.ContractID[:], []byte(binding.KeySelector)),
		Fingerprint: binding.Fingerprint, WrapProfile: binding.WrapProfile, ProtectionClass: binding.ProtectionClass}, nil
}

func (*KeyAccess) QualificationProfile() contract.KeyQualificationProfile {
	return contract.KeyQualificationProfile{ContractID: Contracts().KMS, PublicReadLimit: 3}
}

func (*KeyAccess) DecodeKMSIdentities(a, b contract.KMSBinding) (contract.KMSIdentityPair, error) {
	return DecodeKMSIdentities(a, b)
}

func (*PublicEncryptionQualifier) QualificationProfile() contract.KeyQualificationProfile {
	return contract.KeyQualificationProfile{ContractID: Contracts().KMS, PublicReadLimit: 3}
}
