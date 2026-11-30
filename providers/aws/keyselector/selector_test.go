package keyselector

import "testing"

// full_only: false
func TestKeySelectorKeepsExactResourceAndSigningRules(t *testing.T) {
	for _, tc := range []struct {
		selector      string
		signing, want bool
	}{
		{"arn:aws:kms:us-east-1:123456789012:key/12345678-1234-1234-1234-123456789012", true, true},
		{"arn:aws:kms:us-east-1:123456789012:key/mrk-12345678901234567890123456789012", false, true},
		{"arn:aws:kms:us-east-1:123456789012:key/mrk-12345678901234567890123456789012", true, false},
		{"arn:aws:kms:cn-north-1:123456789012:key/12345678-1234-1234-1234-123456789012", false, false},
		{"alias/example", false, false},
		{"arn:aws:kms:us-east-1:123456789012:alias/example", true, false},
	} {
		if got := Valid(tc.selector, tc.signing); got != tc.want {
			t.Fatal("selector admission differs", tc.selector, got)
		}
	}
}
