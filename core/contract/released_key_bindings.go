package contract

import (
	"strconv"
	"strings"
)

// ReleasedKMSBindingsIndependent checks the authority/recovery separation relation.
// Provider permission and state remain provider checks. This relation validates
// the selector syntax needed to prove that the parents are separate.
func ReleasedKMSBindingsIndependent(a, b KMSBinding) bool {
	if !a.Provider.Valid() || a.Provider != b.Provider || a.Fingerprint.IsZero() || b.Fingerprint.IsZero() || a.Fingerprint == b.Fingerprint || a.KeySelector == b.KeySelector {
		return false
	}
	switch a.Provider {
	case GCP:
		ap, aok := parseGCPKMSSelector(a.KeySelector)
		bp, bok := parseGCPKMSSelector(b.KeySelector)
		if !aok || !bok {
			return false
		}
		if ap.location != bp.location || ap.keyRing != bp.keyRing || ap.cryptoKey != bp.cryptoKey {
			return true
		}
		return ap.projectKind == bp.projectKind && ap.project != bp.project
	case AWS:
		_, ak, aok := strings.Cut(a.KeySelector, ":key/")
		_, bk, bok := strings.Cut(b.KeySelector, ":key/")
		return aok && bok && ak != "" && bk != "" && (!strings.HasPrefix(ak, "mrk-") || ak != bk)
	}
	return false
}

type gcpKMSParent struct {
	project, location, keyRing, cryptoKey string
	projectKind                           uint8
}

const (
	gcpProjectID uint8 = iota + 1
	gcpProjectNumber
)

func parseGCPKMSSelector(selector string) (gcpKMSParent, bool) {
	if len(selector) == 0 || len(selector) > MaxKeySelector {
		return gcpKMSParent{}, false
	}
	parts := strings.Split(selector, "/")
	if len(parts) != 10 || parts[0] != "projects" || parts[2] != "locations" || parts[4] != "keyRings" || parts[6] != "cryptoKeys" || parts[8] != "cryptoKeyVersions" ||
		!validGCPLocation(parts[3]) || !validGCPKeyID(parts[5]) || !validGCPKeyID(parts[7]) || !canonicalPositiveInt64(parts[9]) {
		return gcpKMSParent{}, false
	}
	kind := gcpProjectKind(parts[1])
	if kind == 0 {
		return gcpKMSParent{}, false
	}
	return gcpKMSParent{project: parts[1], location: parts[3], keyRing: parts[5], cryptoKey: parts[7], projectKind: kind}, true
}

func gcpProjectKind(project string) uint8 {
	if canonicalPositiveInt64(project) {
		return gcpProjectNumber
	}
	if len(project) < 6 || len(project) > 30 || project[0] < 'a' || project[0] > 'z' || !asciiLowerOrDigit(project[len(project)-1]) {
		return 0
	}
	for i := 1; i < len(project)-1; i++ {
		if !asciiLowerOrDigit(project[i]) && project[i] != '-' {
			return 0
		}
	}
	return gcpProjectID
}

func validGCPLocation(location string) bool {
	if len(location) == 0 || location[0] < 'a' || location[0] > 'z' || !asciiLowerOrDigit(location[len(location)-1]) {
		return false
	}
	for i := 1; i < len(location)-1; i++ {
		if !asciiLowerOrDigit(location[i]) && location[i] != '-' {
			return false
		}
	}
	return true
}

func validGCPKeyID(id string) bool {
	if len(id) == 0 || len(id) > 63 {
		return false
	}
	for i := 0; i < len(id); i++ {
		if !asciiLowerOrDigit(id[i]) && (id[i] < 'A' || id[i] > 'Z') && id[i] != '_' && id[i] != '-' {
			return false
		}
	}
	return true
}

func asciiLowerOrDigit(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= '0' && c <= '9'
}

func canonicalPositiveInt64(value string) bool {
	n, err := strconv.ParseInt(value, 10, 64)
	return err == nil && n > 0 && strconv.FormatInt(n, 10) == value
}

// KMSBindingView borrows KeySelector and SPKI. Keep its input unchanged until
