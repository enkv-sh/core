//go:build enkv_gcp && !enkv_aws

package records

import (
	gcpcodec "enkv.sh/providers/gcp/storeconfig"
)

var publicEvidenceAWSPrefix func(string) bool
var publicEvidenceGCPPrefix = gcpcodec.PrefixValid
