//go:build enkv_gcp && !enkv_aws

package trust

import (
	gcpcodec "enkv.sh/providers/gcp/keyselector"
)

var administrativeAWSRegion func(string) (string, bool)
var administrativeGCPRegion func(string) (string, bool) = func(v string) (string, bool) { s, ok := gcpcodec.Parse(v, true); return s.Region, ok }
