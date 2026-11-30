package contract

type KeyQualificationProfile struct {
	ContractID      ID
	PublicReadLimit uint32
}

func (v KeyQualificationProfile) Valid() bool {
	return !v.ContractID.IsZero() && v.PublicReadLimit > 0
}

type KMSIdentityFacts struct {
	ContractID, RuleID, BindingDigest, ParentID, MaterialID ID
	IdentityInputDigest                                     ID
}

type KMSIdentityPair struct {
	Left, Right KMSIdentityFacts
	Comparable  bool
}

type KMSIdentityDecoder func(KMSBinding, KMSBinding) (KMSIdentityPair, error)

func (v KMSIdentityFacts) ValidFor(binding KMSBinding, selected ID) bool {
	digest, err := PublicBindingDigest(binding)
	return err == nil && v.ValidPublicFor(binding, selected) && !v.BindingDigest.IsZero() && v.BindingDigest == digest
}

func KMSIdentityInputDigest(binding KMSBinding) (ID, error) {
	if binding.Provider == 0 || keySelectorError(binding.KeySelector) != nil || ValidatePublicEncryptionKey(binding.SPKI, binding.Fingerprint) != nil {
		return ID{}, ErrRecord
	}
	w := cryptoHashWriter("ENKV/KMS-IDENTITY-INPUT/v1\x00")
	w.u8(uint8(binding.Provider))
	w.blob([]byte(binding.KeySelector))
	w.blob(binding.SPKI)
	w.id(binding.Fingerprint)
	return w.result(0).Digest, nil
}

func (v KMSIdentityFacts) ValidPublicFor(binding KMSBinding, selected ID) bool {
	digest, err := KMSIdentityInputDigest(binding)
	return err == nil && v.ContractID == selected && publicIDsValid(v.ContractID, v.RuleID, v.ParentID, v.MaterialID, v.IdentityInputDigest) && v.IdentityInputDigest == digest
}

func IndependentQualifiedKMSBindings(a, b KMSBinding, selected ID, decode KMSIdentityDecoder) bool {
	if decode == nil || selected.IsZero() || a.Provider != b.Provider || a.Fingerprint == b.Fingerprint || a.KeySelector == b.KeySelector {
		return false
	}
	facts, err := decode(a, b)
	return err == nil && facts.Comparable && facts.Left.ValidFor(a, selected) && facts.Right.ValidFor(b, selected) &&
		facts.Left.RuleID == facts.Right.RuleID && facts.Left.ParentID != facts.Right.ParentID && facts.Left.MaterialID != facts.Right.MaterialID
}

func IndependentPublicKMSBindings(a, b KMSBinding, selected ID, decode KMSIdentityDecoder) bool {
	if decode == nil || selected.IsZero() || a.Provider != b.Provider || a.Fingerprint == b.Fingerprint || a.KeySelector == b.KeySelector {
		return false
	}
	facts, err := decode(a, b)
	return err == nil && facts.Comparable && facts.Left.ValidPublicFor(a, selected) && facts.Right.ValidPublicFor(b, selected) && facts.Left.RuleID == facts.Right.RuleID && facts.Left.ParentID != facts.Right.ParentID && facts.Left.MaterialID != facts.Right.MaterialID
}

// KeyQualificationFacts are complete only after the exact public resource,
// generation, algorithm and protection facts have passed provider validation.
type KeyQualificationFacts struct {
	Identity        KMSIdentityFacts
	Generation      ID
	Fingerprint     ID
	WrapProfile     uint16
	ProtectionClass uint8
}

func (v KeyQualificationFacts) ValidFor(binding KMSBinding, selected ID) bool {
	return v.Identity.ValidFor(binding, selected) && !v.Generation.IsZero() && v.Fingerprint == binding.Fingerprint &&
		v.WrapProfile == binding.WrapProfile && v.ProtectionClass == binding.ProtectionClass
}

type KeyQualificationRuntime interface {
	QualificationProfile() KeyQualificationProfile
}
