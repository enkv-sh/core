//go:build !enkv_aws && !enkv_gcp

package qualifiedcell_test

import (
	"testing"

	"enkv.sh/core/contract"
	"enkv.sh/core/testsupport/providercell"
	"enkv.sh/core/testsupport/qualifiedcell"
)

// full_only: false
func TestQualifiedFixturesKeepCanonicalProviderOwnership(t *testing.T) {
	domain := contract.ID{7}
	for _, row := range []struct {
		family        contract.Family
		region, owner string
	}{
		{contract.AWS, "us-east-1", "123456789012"},
		{contract.GCP, "us-central1", ""},
	} {
		selected := qualifiedcell.Checks(row.family)
		if !selected.Matches(providercell.Contracts(row.family)) {
			t.Fatal("fixture selected mismatched compiled checks", row.family)
		}
		location, ok := qualifiedcell.Location(row.family, row.region, "fixture-bucket", "fixture", row.owner)
		if !ok {
			t.Fatal("fixture refused its canonical provider input", row.family)
		}
		configuration, ok := qualifiedcell.Configuration(row.family, domain, location)
		if !ok {
			t.Fatal("fixture refused its canonical configuration", row.family)
		}
		decoded, ok := selected.DecodeStoreConfiguration(configuration)
		if !ok || decoded.Provider != row.family || decoded.Contracts != providercell.Contracts(row.family) || decoded.Location != location.Location || decoded.Owner != row.owner || !selected.MatchStoreConfiguration(decoded, configuration) {
			t.Fatal("fixture lost its exact canonical owner", row.family)
		}
		other := contract.AWS
		if row.family == contract.AWS {
			other = contract.GCP
		}
		if _, ok := qualifiedcell.Configuration(other, domain, location); ok {
			t.Fatal("fixture accepted another provider's location", row.family)
		}
		if _, ok := qualifiedcell.Checks(other).DecodeStoreConfiguration(configuration); ok {
			t.Fatal("fixture decoded another provider's configuration", row.family)
		}
		otherLocation, ok := qualifiedcell.Location(row.family, row.region, "another-bucket", "fixture", row.owner)
		if !ok {
			t.Fatal("fixture refused an independent valid location", row.family)
		}
		otherConfiguration, ok := qualifiedcell.Configuration(row.family, domain, otherLocation)
		if !ok || selected.MatchStoreConfiguration(decoded, otherConfiguration) {
			t.Fatal("fixture matched another canonical location", row.family)
		}
		damaged := configuration
		damaged.Owner = "another-owner"
		if _, ok := selected.DecodeStoreConfiguration(damaged); ok {
			t.Fatal("fixture accepted an invalid qualified owner", row.family)
		}
	}
	if _, ok := qualifiedcell.Location(contract.AWS, "us-east-1", "fixture-bucket", "fixture", ""); !ok {
		t.Fatal("prequalification AWS location refused an as-yet unknown owner")
	}
	for _, family := range []contract.Family{0, 112} {
		if qualifiedcell.Checks(family).Valid() {
			t.Fatal("fixture qualified an unknown provider", family)
		}
		if _, ok := qualifiedcell.Location(family, "us-east-1", "fixture-bucket", "fixture", "123456789012"); ok {
			t.Fatal("fixture located an unknown provider", family)
		}
		if _, ok := qualifiedcell.Configuration(family, domain, contract.StoreLocation{}); ok {
			t.Fatal("fixture configured an unknown provider", family)
		}
	}
}
