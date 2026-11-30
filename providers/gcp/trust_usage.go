package gcp

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"enkv.sh/core/contract"
	"io"
	"net/http"
	"strconv"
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
	return contract.TrustUsageProfile{ContractID: Contracts().Trust, PublicReadLimit: 3, SigningLimit: 1}
}
func (a *PublicSigningAnchor) UsageProfile() contract.TrustUsageProfile {
	return contract.TrustUsageProfile{ContractID: Contracts().Trust, PublicReadLimit: 3}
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
	capture := &trustUsageCapture{limit: 3, allow: signingRequestAllowed(binding.KeySelector, true, binding.Role, contract.ID{})}
	defer func() { usage := capture.result(scope, contract.TrustPublicKeyRead, out.Reason); out.Usage = &usage }()
	if ctx == nil || t == nil || scope.Operation != contract.TrustPublicQualification || !contract.TrustScopeMatchesBinding(scope, Contracts().Trust, binding) {
		return contract.SigningQualificationResult{Reason: contract.ReasonProof}
	}
	return t.QualifySigningBinding(context.WithValue(ctx, trustUsageKey{}, capture), binding)
}
func (a *PublicSigningAnchor) QualifySigningBindingScoped(ctx context.Context, binding contract.PublicSigningBinding, scope contract.TrustUsageScope) (out contract.SigningQualificationResult) {
	capture := &trustUsageCapture{limit: 3, allow: signingRequestAllowed(binding.KeySelector, true, binding.Role, contract.ID{})}
	defer func() { usage := capture.result(scope, contract.TrustPublicKeyRead, out.Reason); out.Usage = &usage }()
	if ctx == nil || a == nil || scope.Operation != contract.TrustPublicQualification || !contract.TrustScopeMatchesBinding(scope, Contracts().Trust, binding) {
		return contract.SigningQualificationResult{Reason: contract.ReasonProof}
	}
	return a.QualifySigningBinding(context.WithValue(ctx, trustUsageKey{}, capture), binding)
}

func (t *Trust) scopedBinding(b contract.PublicSigningBinding) bool {
	public, err := x509.MarshalPKIXPublicKey(t.verifier)
	return err == nil && b.Provider == contract.GCP && b.Role == t.role && b.KeySelector == t.keyVersion && b.Binding.Trust == t.identity && bytes.Equal(public, b.SPKI)
}
func signingRequestAllowed(selector string, public bool, role uint8, expected contract.ID) func(*http.Request) bool {
	return func(req *http.Request) bool {
		path := "/v1/" + selector
		if public {
			return req.Method == http.MethodGet && (req.URL.Path == path+"/publicKey" || role == contract.RecoverySigningRole && req.URL.Path == path)
		}
		if req.Method != http.MethodPost || req.URL.Path != path+":asymmetricSign" || req.Body == nil {
			return false
		}
		body, err := io.ReadAll(io.LimitReader(req.Body, 4097))
		closeErr := req.Body.Close()
		req.Body = io.NopCloser(bytes.NewReader(body))
		if err != nil || closeErr != nil || len(body) > 4096 {
			return false
		}
		var input struct {
			Digest struct {
				Sha256 string `json:"sha256"`
			} `json:"digest"`
			CRC string `json:"digestCrc32c"`
		}
		if json.Unmarshal(body, &input) != nil {
			return false
		}
		digest, err := base64.StdEncoding.Strict().DecodeString(input.Digest.Sha256)
		return err == nil && bytes.Equal(digest, expected[:]) && input.CRC == strconv.FormatUint(uint64(crc(expected[:])), 10)
	}
}
