//go:build enkv_aws && !enkv_gcp

package configuration

import (
	"enkv.sh/core/contract"
	"enkv.sh/providers/aws/storeconfig"
)

// CanonicalStoreLocation selects this CLI's sole compiled location codec.
func CanonicalStoreLocation(provider contract.Family, region, bucket, prefix, owner string) (contract.StoreLocation, bool) {
	if provider != contract.AWS {
		return contract.StoreLocation{}, false
	}
	return storeconfig.Location(region, bucket, prefix, owner)
}
func CanonicalStoreConfiguration(provider contract.Family, domain contract.ID, l contract.StoreLocation) (contract.StoreConfiguration, error) {
	if provider != contract.AWS {
		return contract.StoreConfiguration{}, ErrSourceInvalid
	}
	if l.Location != "" {
		return storeConfigurationFromOpaque(provider, domain, l, storeconfig.SemanticID())
	}

	canonical, valid := CanonicalStoreLocation(provider, l.Region, l.Bucket, l.PrefixBeforeHEAD, l.ExpectedOwner)
	if !valid || l.Location != "" && l.Location != canonical.Location || l.Owner != "" && l.Owner != canonical.Owner {
		return contract.StoreConfiguration{}, ErrSourceInvalid
	}
	l = canonical

	if provider != contract.AWS {
		return contract.StoreConfiguration{}, ErrSourceInvalid
	}
	c, ok := storeconfig.Configuration(domain, l)
	if !ok {
		return contract.StoreConfiguration{}, ErrSourceInvalid
	}
	return c, nil
}
func DecodeStoreLocation(c contract.StoreConfiguration) (contract.StoreLocation, bool) {
	if c.Provider != contract.AWS {
		return contract.StoreLocation{}, false
	}
	return storeconfig.DecodeConfiguration(c)
}
func parseStoreFields(provider contract.Family, fields map[string]string) (contract.StoreLocation, string, string) {
	if provider != contract.AWS {
		return contract.StoreLocation{}, "", "invalid-store"
	}
	return storeconfig.ParseFields(fields)
}
func storeFields(provider contract.Family, l contract.StoreLocation) ([][2]string, bool) {
	if provider != contract.AWS {
		return nil, false
	}
	return storeconfig.Fields(l)
}
