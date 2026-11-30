package qualifiedcell

import "enkv.sh/core/contract"

func Location(code contract.Family, region, bucket, prefix, owner string) (contract.StoreLocation, bool) {
	var create func(string, string, string, string) (contract.StoreLocation, bool)
	switch code {
	case contract.AWS:
		create = awsLocation
	case contract.GCP:
		create = gcpLocation
	}
	if create == nil {
		return contract.StoreLocation{}, false
	}
	return create(region, bucket, prefix, owner)
}

func Configuration(code contract.Family, domain contract.ID, location contract.StoreLocation) (contract.StoreConfiguration, bool) {
	var create func(contract.ID, contract.StoreLocation) (contract.StoreConfiguration, bool)
	switch code {
	case contract.AWS:
		create = awsConfiguration
	case contract.GCP:
		create = gcpConfiguration
	}
	if create == nil {
		return contract.StoreConfiguration{}, false
	}
	return create(domain, location)
}
