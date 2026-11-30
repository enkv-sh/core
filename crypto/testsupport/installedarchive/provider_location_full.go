//go:build !enkv_aws && !enkv_gcp

package installedarchive

import (
	"enkv.sh/core/contract"
	awscodec "enkv.sh/providers/aws/storeconfig"
	gcpcodec "enkv.sh/providers/gcp/storeconfig"
)

var archiveAWSLocation func(contract.StoreLocation) (contract.StoreLocation, bool) = func(v contract.StoreLocation) (contract.StoreLocation, bool) {
	return awscodec.Location(v.Region, v.Bucket, v.PrefixBeforeHEAD, v.ExpectedOwner)
}
var archiveGCPLocation func(contract.StoreLocation) (contract.StoreLocation, bool) = func(v contract.StoreLocation) (contract.StoreLocation, bool) {
	return gcpcodec.Location(v.Region, v.Bucket, v.PrefixBeforeHEAD, v.ExpectedOwner)
}
