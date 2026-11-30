//go:build enkv_gcp && !enkv_aws

package qualifiedcell

import (
	"enkv.sh/core/contract"
	provider "enkv.sh/providers/gcp"
	gcpcodec "enkv.sh/providers/gcp/storeconfig"
)

func Checks(code contract.Family) contract.ProviderChecks {
	if code != contract.GCP {
		return contract.ProviderChecks{}
	}
	return provider.Checks()
}

var awsLocation func(string, string, string, string) (contract.StoreLocation, bool)
var awsConfiguration func(contract.ID, contract.StoreLocation) (contract.StoreConfiguration, bool)

var gcpLocation func(string, string, string, string) (contract.StoreLocation, bool) = gcpcodec.Location
var gcpConfiguration func(contract.ID, contract.StoreLocation) (contract.StoreConfiguration, bool) = gcpcodec.Configuration
