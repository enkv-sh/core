package awsprovider

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"enkv.sh/core/contract"
	"io"
	"net/http"
	"sync"
)

type trustUsageKey struct{}
type trustUsageCapture struct {
	mu      sync.Mutex
	limit   uint32
	entered uint32
	counts  contract.UseCounts
	allow   func(*http.Request) bool
}

func (c *trustUsageCapture) enter(req *http.Request) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entered >= c.limit || c.allow == nil || !c.allow(req) {
		return false
	}
	c.entered++
	return true
}
func (c *trustUsageCapture) finish(response *http.Response, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case err != nil || response == nil:
		c.counts.Unknown++
	case response.StatusCode == http.StatusForbidden || response.StatusCode == http.StatusUnauthorized:
		c.counts.Denied++
	case response.StatusCode < 200 || response.StatusCode >= 300:
		c.counts.Failed++
	default:
		c.counts.Completed++
	}
}
func (c *trustUsageCapture) result(scope contract.TrustUsageScope, kind uint8, reason contract.Reason) contract.TrustUsageRecord {
	c.mu.Lock()
	defer c.mu.Unlock()
	counts := c.counts
	if reason == contract.ReasonAccess && counts.Failed > 0 {
		counts.Failed--
		counts.Denied++
	}
	return contract.TrustUsageRecord{Scope: scope, Uses: []contract.TrustUse{{Kind: kind, Counts: counts}}}
}
func (t *Trust) UsageProfile() contract.TrustUsageProfile {
	return contract.TrustUsageProfile{ContractID: Contracts().Trust, PublicReadLimit: 2, SigningLimit: 1}
}
func (a *PublicSigningAnchor) UsageProfile() contract.TrustUsageProfile {
	return contract.TrustUsageProfile{ContractID: Contracts().Trust, PublicReadLimit: 2}
}
func (t *Trust) SignScoped(ctx context.Context, request contract.SignRequest, binding contract.PublicSigningBinding, scope contract.TrustUsageScope) (out contract.SignResult) {
	capture := &trustUsageCapture{limit: 1, allow: signingRequestAllowed(binding.KeySelector, false, binding.Role, request.Digest())}
	defer func() { usage := capture.result(scope, contract.TrustPrivateSigning, out.Reason); out.Usage = &usage }()
	if ctx == nil || t == nil || scope.Operation != contract.TrustSigning || scope.RequestDigest != request.Digest() || scope.SigningPurpose != request.Purpose() || !contract.TrustScopeMatchesBinding(scope, Contracts().Trust, binding) || !t.scopedBinding(binding) {
		return contract.SignResult{Reason: contract.ReasonProof}
	}
	return t.Sign(context.WithValue(ctx, trustUsageKey{}, capture), request)
}
func (t *Trust) QualifySigningBindingScoped(ctx context.Context, binding contract.PublicSigningBinding, scope contract.TrustUsageScope) (out contract.SigningQualificationResult) {
	capture := &trustUsageCapture{limit: 2, allow: signingRequestAllowed(binding.KeySelector, true, binding.Role, contract.ID{})}
	defer func() { usage := capture.result(scope, contract.TrustPublicKeyRead, out.Reason); out.Usage = &usage }()
	if ctx == nil || t == nil || scope.Operation != contract.TrustPublicQualification || !contract.TrustScopeMatchesBinding(scope, Contracts().Trust, binding) {
		return contract.SigningQualificationResult{Reason: contract.ReasonProof}
	}
	return t.QualifySigningBinding(context.WithValue(ctx, trustUsageKey{}, capture), binding)
}
func (a *PublicSigningAnchor) QualifySigningBindingScoped(ctx context.Context, binding contract.PublicSigningBinding, scope contract.TrustUsageScope) (out contract.SigningQualificationResult) {
	capture := &trustUsageCapture{limit: 2, allow: signingRequestAllowed(binding.KeySelector, true, binding.Role, contract.ID{})}
	defer func() { usage := capture.result(scope, contract.TrustPublicKeyRead, out.Reason); out.Usage = &usage }()
	if ctx == nil || a == nil || scope.Operation != contract.TrustPublicQualification || !contract.TrustScopeMatchesBinding(scope, Contracts().Trust, binding) {
		return contract.SigningQualificationResult{Reason: contract.ReasonProof}
	}
	return a.QualifySigningBinding(context.WithValue(ctx, trustUsageKey{}, capture), binding)
}

func (t *Trust) scopedBinding(b contract.PublicSigningBinding) bool {
	return b.Provider == contract.AWS && b.Role == t.config.Role && b.KeySelector == t.config.KeyARN && b.Binding.Trust == t.identity && bytes.Equal(b.SPKI, t.config.PublicKeyDER)
}
func signingRequestAllowed(selector string, public bool, role uint8, expected contract.ID) func(*http.Request) bool {
	return func(req *http.Request) bool {
		if req.Method != http.MethodPost || req.Body == nil {
			return false
		}
		operation := req.Header.Get("X-Amz-Target")
		if public {
			if operation != "TrentService.GetPublicKey" && (role != contract.RecoverySigningRole || operation != "TrentService.DescribeKey") {
				return false
			}
		} else if operation != "TrentService.Sign" {
			return false
		}
		body, err := io.ReadAll(io.LimitReader(req.Body, 4097))
		closeErr := req.Body.Close()
		req.Body = io.NopCloser(bytes.NewReader(body))
		if err != nil || closeErr != nil || len(body) > 4096 {
			return false
		}
		var input struct {
			KeyID            string `json:"KeyId"`
			Message          string
			MessageType      string
			SigningAlgorithm string
		}
		if json.Unmarshal(body, &input) != nil {
			return false
		}
		if input.KeyID != selector {
			return false
		}
		if public {
			return true
		}
		digest, err := base64.StdEncoding.Strict().DecodeString(input.Message)
		return err == nil && bytes.Equal(digest, expected[:]) && input.MessageType == "DIGEST" && input.SigningAlgorithm == "ECDSA_SHA_256"
	}
}
