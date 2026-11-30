package storeconfig

import (
	"encoding/binary"
	"enkv.sh/core/contract"
	"regexp"
	"strings"
)

// Namespace identifies the qualified Store semantics, independent of SDK builds.
const Namespace = "gcp-gcs-json-v2"

func SemanticID() contract.ID {
	id, err := contract.ProviderContractID(contract.StoreContract, Namespace, 1)
	if err != nil {
		panic(err)
	}
	return id
}

func ascii(s string) bool {
	for i := range s {
		if s[i] > 127 {
			return false
		}
	}
	return true
}
func appendField(dst []byte, s string) []byte {
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(s)))
	return append(dst, s...)
}
func canonical(region, bucket, prefix string) string {
	var out []byte
	for _, s := range []string{region, bucket, prefix} {
		out = appendField(out, s)
	}
	return string(out)
}

// Location validates public input and supplies its canonical provider encoding.
func Location(region, bucket, prefix, owner string) (contract.StoreLocation, bool) {
	l := contract.StoreLocation{Provider: contract.GCP, OwnerGuardRequired: false, Region: region, Bucket: bucket, PrefixBeforeHEAD: prefix, ExpectedOwner: owner, Owner: owner, Location: canonical(region, bucket, prefix)}
	return l, ValidateLocation(l)
}

func ValidateLocation(l contract.StoreLocation) bool {
	return l.Provider == contract.GCP && !l.OwnerGuardRequired && validRegion(l.Region) && validBucket(l.Bucket) && validPrefix(l.PrefixBeforeHEAD) && validOwner(l.ExpectedOwner) && l.Owner == l.ExpectedOwner && l.Location == canonical(l.Region, l.Bucket, l.PrefixBeforeHEAD)
}

// Configuration creates the durable v2 helper from qualified local settings.
func Configuration(domain contract.ID, l contract.StoreLocation) (contract.StoreConfiguration, bool) {
	if !ValidateLocation(l) || domain.IsZero() {
		return contract.StoreConfiguration{}, false
	}
	c := contract.StoreConfiguration{Provider: contract.GCP, ConstructionProfile: contract.StoreConstructionProfile, StoreContractID: SemanticID(), DomainID: domain, Location: l.Location, Owner: l.Owner, Region: l.Region, Bucket: l.Bucket, PrefixBeforeHEAD: l.PrefixBeforeHEAD, ExpectedOwner: l.ExpectedOwner}
	return c, contract.StoreConfigurationValid(c)
}

func DecodeConfiguration(c contract.StoreConfiguration) (contract.StoreLocation, bool) {
	if c.ConstructionProfile != contract.StoreConstructionProfile || !contract.StoreConfigurationValid(c) || c.Provider != contract.GCP {
		return contract.StoreLocation{}, false
	}
	if c.StoreContractID != SemanticID() {
		return contract.StoreLocation{}, false
	}
	body := []byte(c.Location)
	fields := [3]string{}
	for i, limit := range []int{64, 222, contract.MaxStorePrefixLength} {
		if len(body) < 4 {
			return contract.StoreLocation{}, false
		}
		n := binary.BigEndian.Uint32(body[:4])
		body = body[4:]
		if n > uint32(limit) || int(n) > len(body) {
			return contract.StoreLocation{}, false
		}
		fields[i] = string(body[:n])
		body = body[n:]
	}
	if len(body) != 0 {
		return contract.StoreLocation{}, false
	}
	l, ok := Location(fields[0], fields[1], fields[2], c.Owner)
	if !ok || c.Region != "" && c.Region != l.Region || c.Bucket != "" && c.Bucket != l.Bucket || c.PrefixBeforeHEAD != "" && c.PrefixBeforeHEAD != l.PrefixBeforeHEAD || c.ExpectedOwner != "" && c.ExpectedOwner != l.ExpectedOwner {
		return contract.StoreLocation{}, false
	}
	return l, true
}

func MatchConfiguration(candidate contract.StoreLocation, c contract.StoreConfiguration) bool {
	if !ValidateLocation(candidate) {
		return false
	}
	selected, ok := DecodeConfiguration(c)
	return ok && selected.Location == candidate.Location && (candidate.Owner == "" || selected.Owner == candidate.Owner)
}

func Codec() contract.StoreCodec {
	return contract.StoreCodec{PublicFields: func(c contract.StoreConfiguration) ([][2]string, bool) {
		location, valid := DecodeConfiguration(c)
		if !valid {
			return nil, false
		}
		return Fields(location)
	}, ValidateLocation: ValidateLocation, MatchConfiguration: MatchConfiguration, DecodeConfiguration: DecodeConfiguration}
}

var regionPattern = regexp.MustCompile(`^[a-z]+(?:-[a-z]+)+[1-9][0-9]*$`)
var bucketPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,220}[a-z0-9]$`)
var segmentPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

func validRegion(s string) bool {
	return len(s) > 0 && len(s) <= 64 && ascii(s) && regionPattern.MatchString(s)
}
func validBucket(s string) bool {
	return ascii(s) && bucketPattern.MatchString(s) && !strings.Contains(s, "..")
}
func validPrefix(s string) bool {
	if len(s) == 0 || len(s) > contract.MaxStorePrefixLength || !ascii(s) {
		return false
	}
	for _, segment := range strings.Split(s, "/") {
		if !segmentPattern.MatchString(segment) {
			return false
		}
	}
	return true
}
func validOwner(s string) bool { return s == "" }

// PrefixValid checks this provider's canonical public namespace syntax.
func PrefixValid(prefix string) bool { return validPrefix(prefix) }

// DeclarationLocation applies this provider's selected-configuration guard.
func DeclarationLocation(region, bucket, prefix, owner string) (contract.StoreLocation, bool) {
	location, valid := Location(region, bucket, prefix, owner)
	return location, valid
}

// ParseFields owns this provider's public source-object syntax.
func ParseFields(fields map[string]string) (contract.StoreLocation, string, string) {
	if len(fields) != 3 {
		return contract.StoreLocation{}, "", "invalid-store"
	}
	for _, name := range []string{"region", "bucket", "prefix"} {
		if fields[name] == "" {
			return contract.StoreLocation{}, name, "invalid-store"
		}
	}
	location, valid := DeclarationLocation(fields["region"], fields["bucket"], fields["prefix"], fields["expected_owner"])
	if !valid {
		return contract.StoreLocation{}, "", "invalid-store"
	}
	return location, "", ""
}

// Fields emits this provider's complete public source-object projection.
func Fields(location contract.StoreLocation) ([][2]string, bool) {
	if _, ok := DeclarationLocation(location.Region, location.Bucket, location.PrefixBeforeHEAD, location.ExpectedOwner); !ok {
		return nil, false
	}
	return [][2]string{{"region", location.Region}, {"bucket", location.Bucket}, {"prefix", location.PrefixBeforeHEAD}}, true
}
