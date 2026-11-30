package awsprovider

import (
	"enkv.sh/core/contract"
	"testing"
)

// full_only: false
func TestQualifiedKMSIdentitiesPreserveReplicaAndMaterialSeparation(t *testing.T) {
	a, b := encryptionBinding(t), encryptionBinding(t)
	a.KeySelector = "arn:aws:kms:us-east-1:123456789012:key/mrk-12345678901234567890123456789012"
	b.KeySelector = "arn:aws:kms:us-west-2:123456789012:key/mrk-12345678901234567890123456789012"
	if contract.IndependentQualifiedKMSBindings(a, b, Contracts().KMS, DecodeKMSIdentities) {
		t.Fatal("replicas proved independent parents")
	}
	b.KeySelector = "arn:aws:kms:us-west-2:123456789012:key/mrk-98765432109876543210987654321098"
	if !contract.IndependentQualifiedKMSBindings(a, b, Contracts().KMS, DecodeKMSIdentities) {
		t.Fatal("different qualified parents refused")
	}
	b.SPKI, b.Fingerprint = a.SPKI, a.Fingerprint
	if contract.IndependentQualifiedKMSBindings(a, b, Contracts().KMS, DecodeKMSIdentities) {
		t.Fatal("same material proved independent")
	}
}
