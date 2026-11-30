// Package keyselector owns the GCP KMS resource grammar.
package keyselector

import (
	"regexp"
	"strconv"
	"strings"
)

var segment = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
var keyID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,63}$`)
var project = regexp.MustCompile(`^(?:[a-z][a-z0-9-]{4,28}[a-z0-9]|[1-9][0-9]{0,19})$`)
var region = regexp.MustCompile(`^[a-z]+(?:-[a-z]+)+[1-9][0-9]*$`)

type Selector struct{ Project, Region, KeyRing, Key, Version string }

func Parse(selector string, signing bool) (Selector, bool) {
	p := strings.Split(selector, "/")
	if len(selector) > 1024 || len(p) != 10 || p[0] != "projects" || p[2] != "locations" || p[4] != "keyRings" || p[6] != "cryptoKeys" || p[8] != "cryptoKeyVersions" {
		return Selector{}, false
	}
	n, err := strconv.ParseInt(p[9], 10, 64)
	if err != nil || n <= 0 || strconv.FormatInt(n, 10) != p[9] {
		return Selector{}, false
	}
	if signing {
		for _, i := range []int{1, 5, 7} {
			if !segment.MatchString(p[i]) {
				return Selector{}, false
			}
		}
	} else if !ProjectValid(p[1]) || !keyID.MatchString(p[5]) || !keyID.MatchString(p[7]) {
		return Selector{}, false
	}
	return Selector{Project: p[1], Region: p[3], KeyRing: p[5], Key: p[7], Version: p[9]}, true
}
func Valid(selector string, signing bool) bool {
	parsed, ok := Parse(selector, signing)
	return ok && region.MatchString(parsed.Region)
}
func ProjectValid(value string) bool { return project.MatchString(value) }
