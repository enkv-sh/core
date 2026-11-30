//go:build enkv_aws && !enkv_gcp

package records

import (
	awscodec "enkv.sh/providers/aws/storeconfig"
)

var publicEvidenceAWSPrefix = awscodec.PrefixValid
var publicEvidenceGCPPrefix func(string) bool
