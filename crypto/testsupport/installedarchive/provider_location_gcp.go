//go:build enkv_gcp && !enkv_aws

package installedarchive

import (
	"enkv.sh/core/contract"
	gcpcodec "enkv.sh/providers/gcp/storeconfig"
)

var archiveAWSLocation func(contract.StoreLocation) (contract.StoreLocation, bool)
var archiveGCPLocation func(contract.StoreLocation) (contract.StoreLocation, bool) = func(v contract.StoreLocation) (contract.StoreLocation, bool) {
	return gcpcodec.Location(v.Region, v.Bucket, v.PrefixBeforeHEAD, v.ExpectedOwner)
}
