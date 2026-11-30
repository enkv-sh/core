package awsprovider

import (
	"strings"
	"testing"
)

// full_only: false
func TestStrongStoreToken(t *testing.T) {
	valid := []string{
		`""`,
		`"opaque-etag"`,
		`"a,b"`,
		`"*"`,
		string([]byte{'"', 0x21, 0x23, 0x7e, 0x80, 0xff, '"'}),
		`"` + strings.Repeat("a", 256-2) + `"`,
	}
	invalid := []string{
		"",
		"*",
		"bare",
		`W/"weak"`,
		`"one", "two"`,
		` "outer"`,
		`"outer" `,
		"\t\"outer\"",
		"\"outer\"\t",
		`"has space"`,
		"\"has\tcontrol\"",
		"\"has\x00control\"",
		"\"has\x7fdelete\"",
		`"has"quote"`,
		`"unterminated`,
		`"` + strings.Repeat("a", 256-1) + `"`,
	}

	for _, v := range valid {
		if !validStoreToken(v) {
			t.Errorf("strong tag rejected %q", v)
		}
	}
	for _, v := range invalid {
		if validStoreToken(v) {
			t.Errorf("invalid tag accepted %q", v)
		}
	}
}
