package contract

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
)

// full_only: false
func TestStoreDisplayPublicObjectBoundaries(t *testing.T) {
	fields := [][2]string{{"rack", "local"}, {"empty", ""}}
	body, valid := EncodeStoreDisplayFields(fields)
	if !valid || string(body) != `{"rack":"local","empty":""}` || cap(body) != len(body) {
		t.Fatal("independent display object differs")
	}
	if !StoreDisplayClaimsMatch([]byte(`{"rack":"local"}`), fields) || StoreDisplayClaimsMatch([]byte(`{"rack":"other"}`), fields) || StoreDisplayClaimsMatch([]byte(`{"credential":"hidden"}`), fields) {
		t.Fatal("selected public subset relation differs")
	}
	for _, text := range []string{`[]`, `{"rack":1}`, `{"rack":"local","rack":"local"}`, `{"rack":"local","r\u0061ck":"local"}`, `{"rack":"\ud800"}`, `{"rack":"\udfff"}`, `{ "rack":"local"}`, `{"rack":null}`} {
		if _, valid := DecodeStoreDisplayFields([]byte(text)); valid {
			t.Fatal("invalid display accepted", text)
		}
	}
	for _, duplicate := range []bool{false, true} {
		offered := append([][2]string(nil), fields...)
		if duplicate {
			offered = append(offered, [2]string{"rack", "second"})
		} else {
			offered[0][1] = strings.Repeat("x", 1025)
		}
		if _, valid := EncodeStoreDisplayFields(offered); valid {
			t.Fatal("invalid author display accepted")
		}
	}
	maximum := [][2]string{{"a", strings.Repeat("x", 1024)}, {"b", strings.Repeat("x", 1024)}, {"c", strings.Repeat("x", 1024)}, {"d", strings.Repeat("x", 995)}}
	body, valid = EncodeStoreDisplayFields(maximum)
	if !valid || len(body) != 4096 {
		t.Fatal("exact independent 4096-byte display refused", len(body))
	}
	decoded, valid := DecodeStoreDisplayFields(body)
	if !valid || len(decoded) != 4 {
		t.Fatal("exact display read refused")
	}
	maximum[3][1] += "x"
	if _, valid := EncodeStoreDisplayFields(maximum); valid {
		t.Fatal("first excess author bytes accepted")
	}
	excess := append(bytes.Clone(body[:len(body)-2]), 'x', '"', '}')
	if len(excess) != 4097 {
		t.Fatal("first excess fixture length")
	}
	if _, valid := DecodeStoreDisplayFields(excess); valid {
		t.Fatal("first excess public bytes accepted")
	}
	maximum = make([][2]string, 64)
	for i := range maximum {
		maximum[i] = [2]string{fmt.Sprintf("f%02d", i), "v"}
	}
	if _, valid := EncodeStoreDisplayFields(maximum); !valid {
		t.Fatal("exact field count refused")
	}
	maximum = append(maximum, [2]string{"excess", "v"})
	if _, valid := EncodeStoreDisplayFields(maximum); valid {
		t.Fatal("first excess field count accepted")
	}
}
