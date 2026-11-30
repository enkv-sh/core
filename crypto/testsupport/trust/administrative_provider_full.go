//go:build !enkv_aws && !enkv_gcp

package trust

import (
	awscodec "enkv.sh/providers/aws/keyselector"
	gcpcodec "enkv.sh/providers/gcp/keyselector"
)

var administrativeAWSRegion func(string) (string, bool) = func(v string) (string, bool) { s, ok := awscodec.Parse(v, true); return s.Region, ok }
var administrativeGCPRegion func(string) (string, bool) = func(v string) (string, bool) { s, ok := gcpcodec.Parse(v, true); return s.Region, ok }
