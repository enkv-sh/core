package format

import (
	"strconv"

	"enkv.sh/core/contract"
)

// Only exact public source frames use the historical HTTP and token grammars.
func releasedStoreMethod(f contract.Family) (string, bool) {
	switch f {
	case contract.AWS:
		return "PUT", true
	case contract.GCP:
		return "POST", true
	default:
		return "", false
	}
}

func releasedTokenValid(t contract.Token) bool {
	if !t.Valid() {
		return false
	}
	v := t.Value
	switch t.Family {
	case contract.GCP:
		n, err := strconv.ParseInt(v, 10, 64)
		return err == nil && n > 0 && strconv.FormatInt(n, 10) == v
	case contract.AWS:
		if len(v) < 2 || v[0] != '"' || v[len(v)-1] != '"' {
			return false
		}
		for i := 1; i < len(v)-1; i++ {
			b := v[i]
			if b != 0x21 && (b < 0x23 || b > 0x7e) && b < 0x80 {
				return false
			}
		}
		return true
	}
	return false
}
