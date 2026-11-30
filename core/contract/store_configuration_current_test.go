package contract

import (
	"bytes"
	"encoding/hex"
	"testing"
)

// full_only: false
func TestCurrentStoreConfigurationIndependentOpaqueBytes(t *testing.T) {
	v := StoreConfiguration{Provider: 112, ConstructionProfile: StoreConstructionProfile, StoreContractID: ID{3}, DomainID: ID{4}, Location: string([]byte{0, 255}), Owner: "local-owner"}
	// Prefix, code, two 32-byte identities and two big-endian blob32 fields.
	expected, _ := hex.DecodeString("454e4b562f53544f52452d434f4e46494755524154494f4e2f76320070030000000000000000000000000000000000000000000000000000000000000004000000000000000000000000000000000000000000000000000000000000000000000200ff0000000b6c6f63616c2d6f776e6572")
	encoded, err := EncodeStoreConfiguration(v)
	if err != nil || !bytes.Equal(encoded, expected) {
		t.Fatalf("opaque configuration differs: %x %v", encoded, err)
	}
	decoded, err := DecodeStoreConfiguration(expected)
	if err != nil || decoded != v {
		t.Fatal("opaque configuration refused", err)
	}
	for _, body := range [][]byte{expected[:len(expected)-1], append(bytes.Clone(expected), 0)} {
		if _, err := DecodeStoreConfiguration(body); err == nil {
			t.Fatal("partial or extra bytes accepted")
		}
	}
}
