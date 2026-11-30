//go:build enkv_aws && !enkv_gcp

package qualifiedcell

import (
	"enkv.sh/core/contract"
	provider "enkv.sh/providers/aws"
	awscodec "enkv.sh/providers/aws/storeconfig"
)

func Checks(code contract.Family) contract.ProviderChecks {
	if code != contract.AWS {
		return contract.ProviderChecks{}
	}
	return provider.Checks()
}

var awsLocation func(string, string, string, string) (contract.StoreLocation, bool) = awscodec.Location
var awsConfiguration func(contract.ID, contract.StoreLocation) (contract.StoreConfiguration, bool) = awscodec.Configuration

var gcpLocation func(string, string, string, string) (contract.StoreLocation, bool)
var gcpConfiguration func(contract.ID, contract.StoreLocation) (contract.StoreConfiguration, bool)
