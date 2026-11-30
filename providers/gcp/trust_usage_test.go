package gcp

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"strconv"
	"testing"

	"enkv.sh/core/contract"
)

// full_only: false
func TestTrustScopedFailureRetainsActualPublicCalls(t *testing.T) {
	for _, role := range []uint8{contract.NormalSigningRole, contract.RecoverySigningRole} {
		t.Run(map[uint8]string{1: "unknown-first-read", 2: "completed-read-then-unknown"}[role], func(t *testing.T) {
			der := anchorPublicKey(t)
			calls := 0
			version := "projects/fixture-project/locations/us-central1/keyRings/ring/cryptoKeys/key/cryptoKeyVersions/1"
			client := makeClient(roundTripFunc(func(*http.Request) (*http.Response, error) {
				calls++
				if role == contract.RecoverySigningRole && calls == 1 {
					public := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
					body, _ := json.Marshal(map[string]any{"name": version, "algorithm": "EC_SIGN_P256_SHA256", "protectionLevel": "SOFTWARE", "pem": string(public), "pemCrc32c": strconv.FormatUint(uint64(crc(public)), 10)})
					return response(200, string(body)), nil
				}
				return nil, errors.New("controlled lost public reply")
			}), &credentials{})
			anchor, err := NewPublicSigningAnchor(context.Background(), PublicSigningAnchorConfig{Role: role, Client: client, Region: "us-central1", KeyVersion: version, CredentialRoute: "fixture-route"})
			if err != nil {
				t.Fatal(err)
			}
			binding := anchorBinding(role, version, der, anchor.Identity())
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
	calls := 0
	client := makeClient(roundTripFunc(func(*http.Request) (*http.Response, error) {
		calls++
		return nil, errors.New("controlled lost signing reply")
	}), &credentials{})
	config := trustConfig(client, der)
	trust, err := NewTrust(context.Background(), config)
	if err != nil {
		t.Fatal(err)
	}
	binding := anchorBinding(contract.NormalSigningRole, config.KeyVersion, der, trust.Identity())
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
			der := anchorPublicKey(t)
			version := "projects/fixture-project/locations/us-central1/keyRings/ring/cryptoKeys/key/cryptoKeyVersions/1"
			calls := 0
			client := makeClient(roundTripFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				var out map[string]any
				if r.URL.Path == "/v1/"+version+"/publicKey" {
					public := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
					out = map[string]any{"name": version, "algorithm": "EC_SIGN_P256_SHA256", "protectionLevel": "SOFTWARE", "pem": string(public), "pemCrc32c": strconv.FormatUint(uint64(crc(public)), 10)}
				} else {
					out = map[string]any{"name": version, "algorithm": "EC_SIGN_P256_SHA256", "state": "ENABLED", "protectionLevel": "SOFTWARE", "generateTime": "2026-01-01T00:00:00Z"}
				}
				body, _ := json.Marshal(out)
				return response(200, string(body)), nil
			}), &credentials{})
			anchor, err := NewPublicSigningAnchor(context.Background(), PublicSigningAnchorConfig{Role: role, Client: client, Region: "us-central1", KeyVersion: version, CredentialRoute: "fixture-route"})
			if err != nil {
				t.Fatal(err)
			}
			binding := anchorBinding(role, version, der, anchor.Identity())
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
