package contract

import (
	"bytes"
	"encoding/json"
	"io"
	"strconv"
	"unicode/utf8"
)

const MaxStoreDisplayBytes = 4096
const MaxStoreDisplayFields = 64

// StoreDisplayFields carries optional public labels. Its names and values come
// only from the selected provider's public codec, never from private setup.
func EncodeStoreDisplayFields(fields [][2]string) ([]byte, bool) {
	if len(fields) > MaxStoreDisplayFields {
		return nil, false
	}
	var out bytes.Buffer
	out.WriteByte('{')
	seen := make(map[string]bool, len(fields))
	for i, field := range fields {
		if field[0] == "" || len(field[0]) > 256 || len(field[1]) > 1024 || !utf8.ValidString(field[0]) || !utf8.ValidString(field[1]) || seen[field[0]] {
			return nil, false
		}
		seen[field[0]] = true
		if i != 0 {
			out.WriteByte(',')
		}
		name, _ := json.Marshal(field[0])
		value, _ := json.Marshal(field[1])
		out.Write(name)
		out.WriteByte(':')
		out.Write(value)
		if out.Len()+1 > MaxStoreDisplayBytes {
			return nil, false
		}
	}
	out.WriteByte('}')
	body := make([]byte, out.Len())
	copy(body, out.Bytes())
	return body, true
}

func DecodeStoreDisplayFields(body []byte) ([][2]string, bool) {
	if len(body) == 0 {
		return nil, true
	}
	if len(body) > MaxStoreDisplayBytes || !utf8.Valid(body) || !json.Valid(body) || !storeDisplayEscapesValid(body) {
		return nil, false
	}
	var compact bytes.Buffer
	if json.Compact(&compact, body) != nil || !bytes.Equal(compact.Bytes(), body) {
		return nil, false
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return nil, false
	}
	fields := make([][2]string, 0)
	seen := map[string]bool{}
	for decoder.More() {
		token, err = decoder.Token()
		name, ok := token.(string)
		if err != nil || !ok || name == "" || len(name) > 256 || seen[name] || len(fields) == MaxStoreDisplayFields {
			return nil, false
		}
		token, err = decoder.Token()
		value, ok := token.(string)
		if err != nil || !ok || len(value) > 1024 {
			return nil, false
		}
		seen[name] = true
		fields = append(fields, [2]string{name, value})
	}
	token, err = decoder.Token()
	if err != nil || token != json.Delim('}') {
		return nil, false
	}
	if _, err = decoder.Token(); err != io.EOF {
		return nil, false
	}
	return fields, true
}

func storeDisplayEscapesValid(body []byte) bool {
	for i := 0; i < len(body); i++ {
		if body[i] != '\\' {
			continue
		}
		i++
		if i >= len(body) {
			return false
		}
		if body[i] != 'u' {
			continue
		}
		if i+4 >= len(body) {
			return false
		}
		n, err := strconv.ParseUint(string(body[i+1:i+5]), 16, 16)
		if err != nil {
			return false
		}
		i += 4
		if n >= 0xdc00 && n <= 0xdfff {
			return false
		}
		if n >= 0xd800 && n <= 0xdbff {
			if i+6 >= len(body) || body[i+1] != '\\' || body[i+2] != 'u' {
				return false
			}
			low, err := strconv.ParseUint(string(body[i+3:i+7]), 16, 16)
			if err != nil || low < 0xdc00 || low > 0xdfff {
				return false
			}
			i += 6
		}
	}
	return true
}

// PublicStoreFields asks only the independently selected canonical codec.
func (c ProviderChecks) PublicStoreFields(configuration StoreConfiguration) ([][2]string, bool) {
	if _, valid := c.DecodeStoreConfiguration(configuration); !valid {
		return nil, false
	}
	if c.entry.store.PublicFields == nil {
		return nil, true
	}
	fields, valid := c.entry.store.PublicFields(configuration)
	if !valid {
		return nil, false
	}
	if _, valid = EncodeStoreDisplayFields(fields); !valid {
		return nil, false
	}
	return fields, true
}

func StoreDisplayClaimsMatch(body []byte, qualified [][2]string) bool {
	offered, valid := DecodeStoreDisplayFields(body)
	if !valid {
		return false
	}
	for _, field := range offered {
		found := false
		for _, actual := range qualified {
			if field[0] == actual[0] {
				found = field[1] == actual[1]
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}
