package storeconfig

import (
	"bytes"
	"encoding/binary"
	"enkv.sh/core/contract"
	"strings"
	"testing"
)

// full_only: false
func TestCanonicalLocationAndSelectedHelper(t *testing.T) {
	location, ok := Location("us-central1", "enkv-example-bucket", "team/prod", "")
	if !ok {
		t.Fatal("location refused")
	}
	var expected []byte
	for _, text := range []string{"us-central1", "enkv-example-bucket", "team/prod"} {
		expected = binary.BigEndian.AppendUint32(expected, uint32(len(text)))
		expected = append(expected, text...)
	}
	if !bytes.Equal([]byte(location.Location), expected) {
		t.Fatal("location codec differs")
	}
	selected, ok := Configuration(contract.ID{1}, location)
	if !ok {
		t.Fatal("configuration refused")
	}
	body, err := contract.EncodeStoreConfiguration(selected)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := contract.DecodeStoreConfiguration(body)
	if err != nil || !MatchConfiguration(location, decoded) {
		t.Fatal("selected helper refused", err)
	}
	projected, ok := DecodeConfiguration(decoded)
	if !ok || projected.Location != location.Location || projected.Owner != location.Owner || projected.PrefixBeforeHEAD != "team/prod" {
		t.Fatal("projection differs")
	}
	changed := location
	changed.Location += "x"
	if MatchConfiguration(changed, decoded) {
		t.Fatal("substituted location accepted")
	}
	wrongContract := decoded
	wrongContract.StoreContractID = contract.ID{99}
	if _, ok := DecodeConfiguration(wrongContract); ok {
		t.Fatal("other semantic contract accepted")
	}
	unsupported := decoded
	unsupported.ConstructionProfile = 1
	if _, ok := DecodeConfiguration(unsupported); ok || MatchConfiguration(location, unsupported) {
		t.Fatal("unsupported current helper profile accepted")
	}
	changedOwner := decoded
	changedOwner.Owner = "210987654321"
	if MatchConfiguration(location, changedOwner) {
		t.Fatal("substituted owner accepted")
	}
}

// full_only: false
func TestLocationRefusesProviderGrammarAndGuardMismatch(t *testing.T) {
	for _, edit := range []func(*contract.StoreLocation){func(l *contract.StoreLocation) { l.Region = "UPPER" }, func(l *contract.StoreLocation) { l.Bucket = "bad..bucket" }, func(l *contract.StoreLocation) { l.PrefixBeforeHEAD = "team//prod" }, func(l *contract.StoreLocation) { l.OwnerGuardRequired = !l.OwnerGuardRequired }, func(l *contract.StoreLocation) { l.Owner = "different" }} {
		location, ok := Location("us-central1", "enkv-example-bucket", "team/prod", "")
		if !ok {
			t.Fatal("fixture refused")
		}
		edit(&location)
		if ValidateLocation(location) {
			t.Fatal("invalid location accepted")
		}
	}
}

// full_only: false
func TestLocationConstructorKeepsProviderAddressBounds(t *testing.T) {
	for _, input := range [][4]string{{"UPPER", "enkv-example-bucket", "team/prod", ""}, {"us-central1", "bad..bucket", "team/prod", ""}, {"us-central1", "enkv-example-bucket", "team//prod", ""}, {"us-central1", "enkv-example-bucket", strings.Repeat("x", contract.MaxStorePrefixLength+1), ""}, {"us-central1", "enkv-example-bucket", "team/prod", "bad-owner"}} {
		if _, ok := Location(input[0], input[1], input[2], input[3]); ok {
			t.Fatal("invalid provider address accepted", input)
		}
	}

	if _, ok := Location("us-central1", "enkv-example-bucket", strings.Repeat("a", 128), ""); !ok {
		t.Fatal("last GCP segment refused")
	}
	if _, ok := Location("us-central1", "enkv-example-bucket", strings.Repeat("a", 129), ""); ok {
		t.Fatal("first GCP segment excess accepted")
	}
}

// full_only: false
func TestSourceFieldsUseTheSelectedProviderOwnerRule(t *testing.T) {
	location, valid := Location("us-central1", "enkv-example", "team/prod", "")
	if !valid {
		t.Fatal("fixture refused")
	}
	fields, valid := Fields(location)
	if !valid {
		t.Fatal("fields refused")
	}
	source := make(map[string]string, len(fields))
	for _, field := range fields {
		source[field[0]] = field[1]
	}
	decoded, field, reason := ParseFields(source)
	if reason != "" || decoded != location {
		t.Fatal("source fields changed", field, reason)
	}
	source["unrecognized"] = "opaque"
	if _, _, reason = ParseFields(source); reason == "" {
		t.Fatal("unknown source field accepted")
	}
	delete(source, "unrecognized")
	source["expected_owner"] = "123456789012"
	if _, _, reason = ParseFields(source); reason == "" {
		t.Fatal("unsupported owner field accepted")
	}
}
