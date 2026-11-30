package contract

const maxTokenValue = 256

// Token carries opaque bytes. The selected Store validates its representation.
type Token struct {
	Family Family
	Value  string
}

type TokenView struct {
	Family Family
	Value  []byte
}

// TokenValueLimit is the largest accepted wire token for a future selection.
func TokenValueLimit(family Family) int {
	if family == 0 {
		return 0
	}
	return maxTokenValue
}

func tokenValid[S ~string | ~[]byte](family Family, value S) bool {
	return family != 0 && len(value) > 0 && len(value) <= maxTokenValue
}

func (t Token) Valid() bool     { return tokenValid(t.Family, t.Value) }
func (t TokenView) Valid() bool { return tokenValid(t.Family, t.Value) }

func (t TokenView) Own() (Token, error) {
	if !t.Valid() {
		return Token{}, ErrRecord
	}
	return Token{Family: t.Family, Value: string(t.Value)}, nil
}

func writeToken(w *cryptoWriter, v Token) {
	w.u8(uint8(v.Family))
	w.blob([]byte(v.Value))
}

func readToken(r *cryptoReader) TokenView {
	v := TokenView{Family: Family(r.u8()), Value: r.blob(maxTokenValue)}
	if r.err == nil && !v.Valid() {
		r.err = ErrRecord
	}
	return v
}

func AppendToken(dst []byte, v Token) ([]byte, error) {
	if !v.Valid() {
		return nil, ErrRecord
	}
	w := cryptoWriter{b: dst}
	writeToken(&w, v)
	return w.b, nil
}

func ParseToken(b []byte) (Token, int, error) {
	r := newRecordReader(b)
	v := readToken(&r)
	if r.err != nil {
		return Token{}, 0, r.failure()
	}
	return Token{Family: v.Family, Value: string(v.Value)}, r.i, nil
}
