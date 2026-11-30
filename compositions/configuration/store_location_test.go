package configuration

import (
	"bytes"
	"testing"

	"enkv.sh/core/contract"
)

// full_only: false
func TestStoreSourceKeepsRecordedHelperAndOpaqueBasisSeparate(t *testing.T) {
	model, err := Parse(t.Context(), writePair(t, sourceSetupJSON, sourceGeneratedJSON, JSON))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = StoreConfigurationForModel(model); err == nil {
		t.Fatal("opaque invalid basis admitted as a selected Store")
	}
	if !bytes.Equal(model.Basis.Descriptor, []byte{1}) {
		t.Fatal("source basis changed")
	}
	model.Basis.clear()
	current, err := StoreConfigurationForModel(model)
	if err != nil || current.ConstructionProfile != contract.StoreConstructionProfile {
		t.Fatal("fresh helper refused", err)
	}
	currentID, err := contract.StoreConfigurationID(current)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := StoreConfigurationForIdentity(model.Provider, model.DomainID, model.Store, currentID); err != nil {
		t.Fatal("current helper identity refused", err)
	}
	if _, err := StoreConfigurationForIdentity(model.Provider, model.DomainID, model.Store, contract.Hash([]byte("foreign helper"))); err == nil {
		t.Fatal("foreign helper identity accepted")
	}
	raw, err := contract.EncodeStoreConfiguration(current)
	if err != nil {
		t.Fatal(err)
	}
	model.Basis.StoreConfiguration = raw
	selected, err := StoreConfigurationForModel(model)
	if err != nil || selected.ConstructionProfile != contract.StoreConstructionProfile {
		t.Fatal("recorded helper replaced", err)
	}
	again, err := contract.EncodeStoreConfiguration(selected)
	if err != nil || !bytes.Equal(raw, again) {
		t.Fatal("recorded helper bytes changed", err)
	}
	if err = RefreshPublic(model); err != nil || model.Public.Store.ConstructionProfile.Value != contract.StoreConstructionProfile {
		t.Fatal("recorded public profile changed", err)
	}
	model.Store.ExpectedOwner = "210987654321"
	model.Store.Owner = model.Store.ExpectedOwner
	if _, err = StoreConfigurationForModel(model); err == nil {
		t.Fatal("different independently configured owner accepted")
	}
}

// full_only: false
func TestCurrentStoreOpaqueInputDoesNotRequireDisplayProjections(t *testing.T) {
	for _, tc := range []struct {
		provider              contract.Family
		region, bucket, owner string
	}{{contract.AWS, "us-east-1", "enkv-example", "123456789012"}, {contract.GCP, "us-central1", "enkv-example", ""}} {
		domain := contract.ID{7}
		location, valid := CanonicalStoreLocation(tc.provider, tc.region, tc.bucket, "team/prod", tc.owner)
		if !valid {
			t.Fatal("compiled current provider fixture refused")
		}
		expected, err := CanonicalStoreConfiguration(tc.provider, domain, location)
		if err != nil {
			t.Fatal(err)
		}
		encodedOnly := contract.StoreLocation{Provider: tc.provider, Location: location.Location, Owner: location.Owner}
		got, err := CanonicalStoreConfiguration(tc.provider, domain, encodedOnly)
		if err != nil || got != expected {
			t.Fatal("opaque input required optional display", err)
		}
		model := &Model{Provider: tc.provider, DomainID: domain, Store: encodedOnly, Resolved: true}
		decoded, err := StoreLocationForModel(model)
		if err != nil || decoded.Location != location.Location || decoded.Owner != location.Owner || decoded.Region != tc.region || decoded.Bucket != tc.bucket {
			t.Fatal("source location lost selected codec facts", err)
		}
		if err = RefreshPublic(model); err != nil || model.Public.Store.Region.Value != tc.region || model.Public.Store.Bucket.Value != tc.bucket || len(model.Public.Store.Display.Value) == 0 {
			t.Fatal("source public projection required display input", err)
		}
		for _, field := range []string{"region", "bucket", "prefix", "owner"} {
			wrong := encodedOnly
			switch field {
			case "region":
				wrong.Region = "different"
			case "bucket":
				wrong.Bucket = "different"
			case "prefix":
				wrong.PrefixBeforeHEAD = "different"
			case "owner":
				wrong.ExpectedOwner = "different"
			}
			if _, err = CanonicalStoreConfiguration(tc.provider, domain, wrong); err == nil {
				t.Fatal("present contradictory display accepted", field)
			}
		}
	}
	if _, err := CanonicalStoreConfiguration(99, contract.ID{1}, contract.StoreLocation{Location: "opaque", Owner: "public"}); err == nil {
		t.Fatal("unrecognized provider admitted")
	}
}
