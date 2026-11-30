package awsprovider

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	"enkv.sh/core/contract"
)

// full_only: false
func TestTrustScopedFailureRetainsActualPublicCalls(t *testing.T) {
	for _, role := range []uint8{contract.NormalSigningRole, contract.RecoverySigningRole} {
		t.Run(map[uint8]string{1: "unknown-first-read", 2: "completed-read-then-unknown"}[role], func(t *testing.T) {
			der := anchorPublicKey(t)
			sc := testStoreConfig()
			calls := 0
			config := PublicSigningAnchorConfig{Role: role, Region: sc.Region, KeyARN: "arn:aws:kms:us-east-1:123456789012:key/12345678-1234-1234-1234-123456789012", CredentialRoute: sc.CredentialRoute, Credentials: sc.Credentials, Timeout: sc.Timeout}
			anchor, err := newPublicSigningAnchor(config, roundTripFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				if role == contract.RecoverySigningRole && calls == 1 {
					body, _ := json.Marshal(map[string]any{"KeyId": config.KeyARN, "KeySpec": "ECC_NIST_P256", "KeyUsage": "SIGN_VERIFY", "PublicKey": base64.StdEncoding.EncodeToString(der), "SigningAlgorithms": []string{"ECDSA_SHA_256"}})
					return response(200, string(body), http.Header{"Content-Type": []string{"application/x-amz-json-1.1"}}), nil
				}
				return nil, errors.New("controlled lost public reply")
			}))
			if err != nil {
				t.Fatal(err)
			}
			binding := anchorBinding(role, config.KeyARN, der, anchor.Identity())
			scope, err := contract.NewTrustUsageScope(binding.BindingID, Contracts().Trust, binding, contract.OrdinaryWrapSubject, binding.Binding.ControlIncarnationID, nil)
			if err != nil {
				t.Fatal(err)
			}
			got := anchor.QualifySigningBindingScoped(context.Background(), binding, scope)
			want := contract.UseCounts{Unknown: 1}
			if role == contract.RecoverySigningRole {
				want.Completed = 1
			}
			if got.Qualified != 0 || got.Usage == nil || contract.ValidateTrustUsage(scope, anchor.UsageProfile(), *got.Usage, false) != nil || got.Usage.Uses[0].Counts != want || calls != int(role) {
				t.Fatal("lost scoped public failure", got, calls)
			}
		})
	}
}

// full_only: false
func TestTrustScopedUnknownSigningHasNoPublicAuthority(t *testing.T) {
	der := anchorPublicKey(t)
	sc := testStoreConfig()
	calls := 0
	config := TrustConfig{Role: contract.NormalSigningRole, Region: sc.Region, KeyARN: "arn:aws:kms:us-east-1:123456789012:key/12345678-1234-1234-1234-123456789012", PublicKeyDER: der, CredentialRoute: sc.CredentialRoute, Credentials: sc.Credentials, Timeout: sc.Timeout}
	trust, err := newTrust(config, roundTripFunc(func(*http.Request) (*http.Response, error) {
		calls++
		return nil, errors.New("controlled lost signing reply")
	}))
	if err != nil {
		t.Fatal(err)
	}
	binding := anchorBinding(config.Role, config.KeyARN, der, trust.Identity())
	request, err := contract.NewBindingRequest(binding.Binding)
	if err != nil {
		t.Fatal(err)
	}
	scope, err := contract.NewTrustUsageScope(binding.BindingID, Contracts().Trust, binding, contract.OrdinaryWrapSubject, binding.Binding.ControlIncarnationID, &request)
	if err != nil {
		t.Fatal(err)
	}
	got := trust.SignScoped(context.Background(), request, binding, scope)
	if len(got.Signature) != 0 || got.Usage == nil || contract.ValidateTrustUsage(scope, trust.UsageProfile(), *got.Usage, false) != nil || got.Usage.Uses[0].Kind != contract.TrustPrivateSigning || got.Usage.Uses[0].Counts != (contract.UseCounts{Unknown: 1}) || calls != 1 {
		t.Fatal("unknown signing use lost", got, calls)
	}
	scope.Operation = contract.TrustPublicQualification
	scope.SigningPurpose = 0
	scope.RequestDigest = scope.QualificationDigest()
	if denied := trust.SignScoped(context.Background(), request, binding, scope); denied.Reason != contract.ReasonProof || calls != 1 {
		t.Fatal("public qualification authorized signing")
	}
}

// full_only: false
func TestTrustScopedQualificationCountsCompletedCalls(t *testing.T) {
	for _, role := range []uint8{contract.NormalSigningRole, contract.RecoverySigningRole} {
		t.Run(map[uint8]string{1: "one-read", 2: "two-reads"}[role], func(t *testing.T) {
			der, sc := anchorPublicKey(t), testStoreConfig()
			calls := 0
			config := PublicSigningAnchorConfig{Role: role, Region: sc.Region, KeyARN: "arn:aws:kms:us-east-1:123456789012:key/12345678-1234-1234-1234-123456789012", CredentialRoute: sc.CredentialRoute, Credentials: sc.Credentials, Timeout: sc.Timeout}
			anchor, err := newPublicSigningAnchor(config, roundTripFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				var out map[string]any
				if r.Header.Get("X-Amz-Target") == "TrentService.GetPublicKey" {
					out = map[string]any{"KeyId": config.KeyARN, "KeySpec": "ECC_NIST_P256", "KeyUsage": "SIGN_VERIFY", "PublicKey": base64.StdEncoding.EncodeToString(der), "SigningAlgorithms": []string{"ECDSA_SHA_256"}}
				} else {
					out = map[string]any{"KeyMetadata": map[string]any{"Arn": config.KeyARN, "Enabled": true, "KeyState": "Enabled", "Origin": "AWS_KMS", "KeySpec": "ECC_NIST_P256", "KeyUsage": "SIGN_VERIFY"}}
				}
				body, _ := json.Marshal(out)
				return response(200, string(body), nil), nil
			}))
			if err != nil {
				t.Fatal(err)
			}
			binding := anchorBinding(role, config.KeyARN, der, anchor.Identity())
			scope, err := contract.NewTrustUsageScope(binding.BindingID, Contracts().Trust, binding, contract.OrdinaryWrapSubject, binding.Binding.ControlIncarnationID, nil)
			if err != nil {
				t.Fatal(err)
			}
			got := anchor.QualifySigningBindingScoped(context.Background(), binding, scope)
			if got.Qualified != 1 || got.Reason != contract.ReasonNone || got.Usage == nil || contract.ValidateTrustUsage(scope, anchor.UsageProfile(), *got.Usage, true) != nil || got.Usage.Uses[0].Counts != (contract.UseCounts{Completed: uint32(role)}) || calls != int(role) {
				t.Fatal("completed scoped calls were not retained", got, calls)
			}
		})
	}
}
