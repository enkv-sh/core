// Package keyselector owns the AWS KMS resource grammar.
package keyselector

import (
	"regexp"
	"strings"
)

var key = regexp.MustCompile(`^arn:aws:kms:([a-z0-9-]+):([0-9]{12}):key/([a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}|mrk-[a-f0-9]{32})$`)
var region = regexp.MustCompile(`^[a-z]{2}-[a-z]+-[1-9][0-9]*$`)

type Selector struct{ Region, Account, Key string }

func Parse(selector string, signing bool) (Selector, bool) {
	parts := key.FindStringSubmatch(selector)
	if len(selector) > 1024 || len(parts) != 4 || signing && strings.HasPrefix(parts[3], "mrk-") {
		return Selector{}, false
	}
	return Selector{Region: parts[1], Account: parts[2], Key: parts[3]}, true
}
func Valid(selector string, signing bool) bool {
	parsed, ok := Parse(selector, signing)
	return ok && len(parsed.Region) <= 32 && region.MatchString(parsed.Region) && !strings.HasPrefix(parsed.Region, "cn-")
}
