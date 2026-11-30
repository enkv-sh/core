//go:build !enkv_aws && !enkv_gcp

package records

import (
	awscodec "enkv.sh/providers/aws/storeconfig"
	gcpcodec "enkv.sh/providers/gcp/storeconfig"
)

var publicEvidenceAWSPrefix = awscodec.PrefixValid
var publicEvidenceGCPPrefix = gcpcodec.PrefixValid
