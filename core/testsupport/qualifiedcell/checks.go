//go:build !enkv_aws && !enkv_gcp

// Package qualifiedcell selects the real compiled verifiers for integration fixtures.
package qualifiedcell

import (
	"enkv.sh/core/contract"
	awsprovider "enkv.sh/providers/aws"
	awscodec "enkv.sh/providers/aws/storeconfig"
	gcpprovider "enkv.sh/providers/gcp"
	gcpcodec "enkv.sh/providers/gcp/storeconfig"
)

func Checks(code contract.Family) contract.ProviderChecks {
	switch code {
	case contract.AWS:
		return awsprovider.Checks()
	case contract.GCP:
		return gcpprovider.Checks()
	default:
		return contract.ProviderChecks{}
	}
}

var awsLocation func(string, string, string, string) (contract.StoreLocation, bool) = awscodec.Location
var awsConfiguration func(contract.ID, contract.StoreLocation) (contract.StoreConfiguration, bool) = awscodec.Configuration

var gcpLocation func(string, string, string, string) (contract.StoreLocation, bool) = gcpcodec.Location
var gcpConfiguration func(contract.ID, contract.StoreLocation) (contract.StoreConfiguration, bool) = gcpcodec.Configuration
