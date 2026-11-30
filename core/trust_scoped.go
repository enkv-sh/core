package core

import (
	"context"
	"crypto/rand"

	"enkv.sh/core/contract"
)

func trustScope(binding contract.PublicSigningBinding, selected contract.ID, request *contract.SignRequest) (contract.TrustUsageScope, error) {
	var correlation contract.ID
	if _, err := rand.Read(correlation[:]); err != nil {
		return contract.TrustUsageScope{}, err
	}
	kind := contract.OrdinaryWrapSubject
	if binding.Role == contract.RecoverySigningRole {
		kind = contract.RecoveryWrapSubject
	}
	return contract.NewTrustUsageScope(correlation, selected, binding, kind, binding.Binding.ControlIncarnationID, request)
}

func qualifyScopedSigner(ctx context.Context, qualifier contract.ScopedSigningQualifier, binding contract.PublicSigningBinding, selected contract.ID) contract.SigningQualificationResult {
	if qualifier == nil {
		return contract.SigningQualificationResult{Reason: contract.ReasonProof}
	}
	profile := qualifier.UsageProfile()
	if profile.ContractID != selected || profile.PublicReadLimit == 0 {
		return contract.SigningQualificationResult{Reason: contract.ReasonProof}
	}
	scope, err := trustScope(binding, selected, nil)
	if err != nil {
		return contract.SigningQualificationResult{Reason: contract.ReasonProof}
	}
	result := qualifier.QualifySigningBindingScoped(ctx, binding, scope)
	if result.Usage == nil || contract.ValidateTrustUsage(scope, profile, *result.Usage, result.Qualified == 1 && result.Reason == contract.ReasonNone) != nil {
		result.Qualified, result.Reason = 0, contract.ReasonProof
	}
	return result
}
