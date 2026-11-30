package contract

import "context"

const (
	TrustPublicQualification uint8 = 1
	TrustSigning             uint8 = 2
	TrustPublicKeyRead       uint8 = 1
	TrustPrivateSigning      uint8 = 2
	TrustUsageMaxLength            = 201
)

type UseCounts struct {
	Completed, Denied, Failed, Unknown uint32
}

func (v UseCounts) Total() uint64 {
	return uint64(v.Completed) + uint64(v.Denied) + uint64(v.Failed) + uint64(v.Unknown)
}

func (v UseCounts) Successful(limit uint32) bool {
	return v.Completed > 0 && v.Total() == uint64(v.Completed) && v.Total() <= uint64(limit)
}

type TrustUsageScope struct {
	CorrelationID, RequestDigest, BindingDigest ID
	Role, SubjectKind                           uint8
	SubjectID, ContractID                       ID
	Operation                                   uint8
	SigningPurpose                              Purpose
}

func (v TrustUsageScope) QualificationDigest() ID {
	w := cryptoHashWriter("ENKV/TRUST/QUALIFY/v1\x00")
	w.id(v.CorrelationID)
	w.id(v.ContractID)
	w.id(v.BindingDigest)
	w.u8(v.Role)
	w.u8(v.SubjectKind)
	w.id(v.SubjectID)
	return w.result(0).Digest
}

func (v TrustUsageScope) Valid() bool {
	if !publicIDsValid(v.CorrelationID, v.RequestDigest, v.BindingDigest, v.SubjectID, v.ContractID) ||
		(v.Role != NormalSigningRole && v.Role != RecoverySigningRole) ||
		(v.SubjectKind != OrdinaryWrapSubject && v.SubjectKind != RecoveryWrapSubject) {
		return false
	}
	switch v.Operation {
	case TrustPublicQualification:
		return v.SigningPurpose == 0 && v.RequestDigest == v.QualificationDigest()
	case TrustSigning:
		return SigningPurposeAllowed(v.Role, v.SigningPurpose)
	default:
		return false
	}
}

type TrustUse struct {
	Kind   uint8
	Counts UseCounts
}

type TrustUsageRecord struct {
	Scope TrustUsageScope
	Uses  []TrustUse
}

// TrustUsageProfile is selected by the trusted composition before dispatch.
// A result cannot raise its limits or add an authorized kind.
type TrustUsageProfile struct {
	ContractID         ID
	PublicReadLimit    uint32
	SigningLimit       uint32
	SigningPublicReads bool
}

type ScopedTrust interface {
	Trust
	UsageProfile() TrustUsageProfile
	SignScoped(context.Context, SignRequest, PublicSigningBinding, TrustUsageScope) SignResult
}

type ScopedSigningQualifier interface {
	UsageProfile() TrustUsageProfile
	QualifySigningBindingScoped(context.Context, PublicSigningBinding, TrustUsageScope) SigningQualificationResult
}

func NewTrustUsageScope(correlation, selected ID, binding PublicSigningBinding, subjectKind uint8, subject ID, request *SignRequest) (TrustUsageScope, error) {
	digest, err := SigningBindingDigest(binding)
	if err != nil {
		return TrustUsageScope{}, err
	}
	scope := TrustUsageScope{CorrelationID: correlation, BindingDigest: digest, Role: binding.Role, SubjectKind: subjectKind, SubjectID: subject, ContractID: selected, Operation: TrustPublicQualification}
	scope.RequestDigest = scope.QualificationDigest()
	if request != nil {
		if !request.Valid() {
			return TrustUsageScope{}, ErrRecord
		}
		scope.Operation, scope.SigningPurpose, scope.RequestDigest = TrustSigning, request.Purpose(), request.Digest()
	}
	if !scope.Valid() {
		return TrustUsageScope{}, ErrRecord
	}
	return scope, nil
}

func TrustScopeMatchesBinding(scope TrustUsageScope, selected ID, binding PublicSigningBinding) bool {
	digest, err := SigningBindingDigest(binding)
	return err == nil && scope.Valid() && scope.ContractID == selected && scope.BindingDigest == digest && scope.Role == binding.Role
}

func (v TrustUsageRecord) valid() bool {
	if !v.Scope.Valid() || len(v.Uses) < 1 || len(v.Uses) > 2 {
		return false
	}
	for i, use := range v.Uses {
		if (use.Kind != TrustPublicKeyRead && use.Kind != TrustPrivateSigning) || i > 0 && v.Uses[i-1].Kind >= use.Kind {
			return false
		}
	}
	return v.Scope.Operation != TrustPublicQualification || len(v.Uses) == 1 && v.Uses[0].Kind == TrustPublicKeyRead
}

func EncodeTrustUsageRecord(v TrustUsageRecord) ([]byte, error) {
	if !v.valid() {
		return nil, ErrRecord
	}
	w := cryptoWriter{b: make([]byte, 0, 167+17*len(v.Uses))}
	w.u16(1)
	w.id(v.Scope.CorrelationID)
	w.id(v.Scope.RequestDigest)
	w.id(v.Scope.BindingDigest)
	w.u8(v.Scope.Role)
	w.u8(v.Scope.SubjectKind)
	w.id(v.Scope.SubjectID)
	w.id(v.Scope.ContractID)
	w.u8(v.Scope.Operation)
	w.u8(uint8(v.Scope.SigningPurpose))
	w.u8(uint8(len(v.Uses)))
	for _, use := range v.Uses {
		w.u8(use.Kind)
		w.u32(use.Counts.Completed)
		w.u32(use.Counts.Denied)
		w.u32(use.Counts.Failed)
		w.u32(use.Counts.Unknown)
	}
	return w.b, nil
}

func DecodeTrustUsageRecord(b []byte) (TrustUsageRecord, error) {
	if len(b) != 184 && len(b) != TrustUsageMaxLength {
		return TrustUsageRecord{}, ErrRecordCapacity
	}
	r := newRecordReader(b)
	if r.u16() != 1 {
		return TrustUsageRecord{}, ErrRecord
	}
	v := TrustUsageRecord{Scope: TrustUsageScope{CorrelationID: r.requiredID(), RequestDigest: r.requiredID(), BindingDigest: r.requiredID(),
		Role: r.u8(), SubjectKind: r.u8(), SubjectID: r.requiredID(), ContractID: r.requiredID(), Operation: r.u8(), SigningPurpose: Purpose(r.u8())}}
	n := r.u8()
	if n < 1 || n > 2 || len(b) != 167+17*int(n) {
		return TrustUsageRecord{}, ErrRecord
	}
	v.Uses = make([]TrustUse, int(n))
	for i := range v.Uses {
		v.Uses[i] = TrustUse{Kind: r.u8(), Counts: UseCounts{Completed: r.u32(), Denied: r.u32(), Failed: r.u32(), Unknown: r.u32()}}
	}
	if err := r.end(); err != nil {
		return TrustUsageRecord{}, err
	}
	if !v.valid() {
		return TrustUsageRecord{}, ErrRecord
	}
	return v, nil
}

func ValidateTrustUsage(scope TrustUsageScope, profile TrustUsageProfile, v TrustUsageRecord, success bool) error {
	if !v.valid() || v.Scope != scope || profile.ContractID != scope.ContractID {
		return ErrRecord
	}
	kinds := []uint8{TrustPublicKeyRead}
	if scope.Operation == TrustSigning {
		kinds = []uint8{TrustPrivateSigning}
		if profile.SigningPublicReads {
			kinds = []uint8{TrustPublicKeyRead, TrustPrivateSigning}
		}
	}
	if len(v.Uses) != len(kinds) {
		return ErrRecord
	}
	for i, use := range v.Uses {
		if use.Kind != kinds[i] {
			return ErrRecord
		}
		limit := profile.PublicReadLimit
		if use.Kind == TrustPrivateSigning {
			limit = profile.SigningLimit
		}
		if limit == 0 || use.Counts.Total() > uint64(limit) {
			return ErrRecord
		}
		if success && (use.Kind == TrustPrivateSigning || scope.Operation == TrustPublicQualification) && !use.Counts.Successful(limit) {
			return ErrRecord
		}
		if success && use.Counts.Total() != uint64(use.Counts.Completed) {
			return ErrRecord
		}
	}
	return nil
}
