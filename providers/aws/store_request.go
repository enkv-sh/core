package awsprovider

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"io"
	"net/http"
	"strconv"
	"strings"
)

// storeMutation is fixed before the SDK constructs or signs the physical request.
// Its body borrows the invocation's immutable copy through the synchronous send.
type storeMutation struct {
	method, path, operation, owner, match, absent string
	body                                          []byte
}

func (s *Store) mutationContext(ctx context.Context, method, key, token string, body []byte) context.Context {
	ctx = operationContext(ctx, maximumPublicResponseBytes)
	a := ctx.Value(attemptKey{}).(*attempt)
	w := &storeMutation{method: method, path: "/" + s.config.Bucket + "/" + key, owner: s.config.ExpectedBucketOwner, match: token, body: body, operation: "PutObject"}
	if method == http.MethodDelete {
		w.operation = "DeleteObject"
	} else if token == "" {
		w.absent = "*"
	}
	a.store = w
	return ctx
}

func exactStoreHeader(h http.Header, name, want string) bool {
	value, present := singletonHeader(h, name)
	if want == "" {
		return !present && value == "" && !storeHeaderPresent(h, name)
	}
	return present && value == want
}

func storeHeaderPresent(h http.Header, name string) bool {
	for key := range h {
		if strings.EqualFold(key, name) {
			return true
		}
	}
	return false
}

func (s *storeMutation) verify(r *http.Request) bool {
	if r.Method != s.method || r.URL.Path != s.path || r.URL.RawQuery != "x-id="+s.operation || r.URL.Fragment != "" || r.URL.Opaque != "" || r.RequestURI != "" ||
		r.Host != "" && r.Host != r.URL.Host || len(r.TransferEncoding) != 0 ||
		!exactStoreHeader(r.Header, "X-Amz-Expected-Bucket-Owner", s.owner) ||
		!exactStoreHeader(r.Header, "If-Match", s.match) || !exactStoreHeader(r.Header, "If-None-Match", s.absent) ||
		!exactStoreHeader(r.Header, "Content-Encoding", "") || !exactStoreHeader(r.Header, "Range", "") {
		return false
	}
	// No SDK change can silently introduce encryption, ACL or metadata effects.
	for name := range r.Header {
		if !strings.HasPrefix(strings.ToLower(name), "x-amz-") {
			continue
		}
		switch strings.ToLower(name) {
		case "x-amz-expected-bucket-owner", "x-amz-checksum-sha256", "x-amz-sdk-checksum-algorithm", "x-amz-content-sha256", "x-amz-date", "x-amz-security-token":
		default:
			return false
		}
	}
	if s.method == http.MethodDelete {
		return r.ContentLength == 0 && (r.Body == nil || r.Body == http.NoBody)
	}
	if r.ContentLength != int64(len(s.body)) || !exactStoreHeader(r.Header, "Content-Type", "application/octet-stream") || r.Body == nil {
		return false
	}
	if storeHeaderPresent(r.Header, "Content-Length") && !exactStoreHeader(r.Header, "Content-Length", strconv.Itoa(len(s.body))) {
		return false
	}
	hash := sha256StoreBody(s.body)
	if !exactStoreHeader(r.Header, "X-Amz-Checksum-Sha256", hash) {
		return false
	}
	if storeHeaderPresent(r.Header, "X-Amz-Sdk-Checksum-Algorithm") && !exactStoreHeader(r.Header, "X-Amz-Sdk-Checksum-Algorithm", "SHA256") {
		return false
	}
	equal := sameStoreBody(r.Body, s.body)
	closeErr := r.Body.Close()
	if !equal || closeErr != nil {
		return false
	}
	r.Body = io.NopCloser(bytes.NewReader(s.body))
	return true
}

func sha256StoreBody(body []byte) string {
	hash := sha256.Sum256(body)
	return base64.StdEncoding.EncodeToString(hash[:])
}

// Compare without allocating another object-sized body.
func sameStoreBody(reader io.Reader, expected []byte) bool {
	var window [32768]byte
	for at := 0; at < len(expected); {
		n := min(len(window), len(expected)-at)
		if _, err := io.ReadFull(reader, window[:n]); err != nil || !bytes.Equal(window[:n], expected[at:at+n]) {
			return false
		}
		at += n
	}
	var extra [1]byte
	n, err := reader.Read(extra[:])
	return n == 0 && err == io.EOF
}
