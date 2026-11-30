//go:build !enkv_aws && !enkv_gcp

package configuration

import (
	"enkv.sh/core/contract"
	awsstoreconfig "enkv.sh/providers/aws/storeconfig"
	gcpstoreconfig "enkv.sh/providers/gcp/storeconfig"
)

// CanonicalStoreLocation selects the full CLI's compiled location codec.
func CanonicalStoreLocation(provider contract.Family, region, bucket, prefix, owner string) (contract.StoreLocation, bool) {
	switch provider {
	case contract.AWS:
		return awsstoreconfig.Location(region, bucket, prefix, owner)
	case contract.GCP:
		return gcpstoreconfig.Location(region, bucket, prefix, owner)
	default:
		return contract.StoreLocation{}, false
	}
}
func CanonicalStoreConfiguration(provider contract.Family, domain contract.ID, l contract.StoreLocation) (contract.StoreConfiguration, error) {
	if l.Location != "" {
		switch provider {
		case contract.AWS:
			return storeConfigurationFromOpaque(provider, domain, l, awsstoreconfig.SemanticID())
		case contract.GCP:
			return storeConfigurationFromOpaque(provider, domain, l, gcpstoreconfig.SemanticID())
		default:
			return contract.StoreConfiguration{}, ErrSourceInvalid
		}
	}

	canonical, valid := CanonicalStoreLocation(provider, l.Region, l.Bucket, l.PrefixBeforeHEAD, l.ExpectedOwner)
	if !valid || l.Location != "" && l.Location != canonical.Location || l.Owner != "" && l.Owner != canonical.Owner {
		return contract.StoreConfiguration{}, ErrSourceInvalid
	}
	l = canonical

	var c contract.StoreConfiguration
	var encoded bool
	switch provider {
	case contract.AWS:
		c, encoded = awsstoreconfig.Configuration(domain, l)
	case contract.GCP:
		c, encoded = gcpstoreconfig.Configuration(domain, l)
	}
	if !encoded {
		return contract.StoreConfiguration{}, ErrSourceInvalid
	}
	return c, nil
}
func DecodeStoreLocation(c contract.StoreConfiguration) (contract.StoreLocation, bool) {
	switch c.Provider {
	case contract.AWS:
		return awsstoreconfig.DecodeConfiguration(c)
	case contract.GCP:
		return gcpstoreconfig.DecodeConfiguration(c)
	default:
		return contract.StoreLocation{}, false
	}
}
func parseStoreFields(provider contract.Family, fields map[string]string) (contract.StoreLocation, string, string) {
	switch provider {
	case contract.AWS:
		return awsstoreconfig.ParseFields(fields)
	case contract.GCP:
		return gcpstoreconfig.ParseFields(fields)
	default:
		return contract.StoreLocation{}, "", "invalid-store"
	}
}
func storeFields(provider contract.Family, l contract.StoreLocation) ([][2]string, bool) {
	switch provider {
	case contract.AWS:
		return awsstoreconfig.Fields(l)
	case contract.GCP:
		return gcpstoreconfig.Fields(l)
	default:
		return nil, false
	}
}
