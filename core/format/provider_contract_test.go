package format

import (
	"bytes"
	"encoding/hex"
	"enkv.sh/core/contract"
	"testing"
)

// full_only: false
func TestConditionalPlan13IndependentWireVectors(t *testing.T) {
	repeatID := func(v byte) ID {
		var id ID
		for i := range id {
			id[i] = v
		}
		return id
	}
	token := contract.Token{Family: 112, Value: string([]byte{0, 255})}
	match, err := contract.MatchHeadCondition(token)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		name        string
		condition   contract.HeadCondition
		length      uint32
		hex, digest string
	}{
		{"absent", contract.AbsentHeadCondition(), 349, "454e4b5606000d700101010101010101010101010101010101010101010101010101010101010101020202020202020202020202020202020202020202020202020202020202020203030303030303030303030303030303030303030303030303030303030303030004040404040404040404040404040404040404040404040404040404040404040000015d", "dd1bf38a5160253cd3f62b77a7c8f8c3d2d01cd9753876cbf80e2f9941e0f907"},
		{"match", match, 420, "454e4b5606000d70010101010101010101010101010101010101010101010101010101010101010102020202020202020202020202020202020202020202020202020202020202020303030303030303030303030303030303030303030303030303030303030303700000000200ff0404040404040404040404040404040404040404040404040404040404040404000001a4", "c8fe06af20169f471542384194a4b7cd4656a0c7f1914032ff4795bb4de48775"},
	} {
		t.Run(row.name, func(t *testing.T) {
			want, err := hex.DecodeString(row.hex)
			if err != nil || contract.Hash(want) != successionLiteralID(t, row.digest) {
				t.Fatal("invalid fixed vector", err)
			}
			p := ConditionalPlan{Family: 112, Store: repeatID(1), Coordinate: repeatID(2), NonBody: repeatID(3), Condition: row.condition, HeadCore: repeatID(4), HeadCoreLength: row.length}
			got, err := EncodeConditionalPlan(p)
			if err != nil || !bytes.Equal(got, want) {
				t.Fatal("encoded condition differs from independent vector", err)
			}
			decoded, err := DecodeConditionalPlan(want)
			if err != nil || decoded != p {
				t.Fatal("independent condition does not decode", err)
			}
		})
	}
}
