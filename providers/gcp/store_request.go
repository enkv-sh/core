package gcp

import (
	"bytes"
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"strconv"
)

// storeMutation binds the generated transport to the admitted logical write.
// body borrows the invocation's immutable copy through the synchronous call.
type storeMutation struct {
	method, bucket, key, generation string
	body                            []byte
}

func (s *Store) mutation(ctx *operation, method, key string, generation int64, body []byte) {
	ctx.store = &storeMutation{method: method, bucket: s.config.Bucket, key: key, generation: strconv.FormatInt(generation, 10), body: body}
}

func (s *storeMutation) verify(r *http.Request, body []byte) bool {
	if r.Method != s.method || r.Host != "" && r.Host != r.URL.Host || r.URL.Fragment != "" || r.URL.Opaque != "" || r.RequestURI != "" || len(r.TransferEncoding) != 0 {
		return false
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return false
	}
	expected := url.Values{"alt": {"json"}, "ifGenerationMatch": {s.generation}, "prettyPrint": {"false"}}
	path := "/storage/v1/b/" + url.PathEscape(s.bucket) + "/o/" + url.PathEscape(s.key)
	if s.method == http.MethodPost {
		path = "/upload/storage/v1/b/" + url.PathEscape(s.bucket) + "/o"
		expected.Set("uploadType", "multipart")
	}
	if query.Encode() != expected.Encode() || r.URL.EscapedPath() != path {
		return false
	}
	if s.method == http.MethodDelete {
		return len(body) == 0 && r.ContentLength == 0
	}
	if r.ContentLength != int64(len(body)) {
		return false
	}
	kind, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || kind != "multipart/related" || len(params) != 1 || params["boundary"] == "" {
		return false
	}
	boundary := params["boundary"]
	if !bytes.HasPrefix(body, []byte("--"+boundary+"\r\n")) || !bytes.HasSuffix(body, []byte("--"+boundary+"--\r\n")) {
		return false
	}
	reader := multipart.NewReader(bytes.NewReader(body), boundary)
	metadata, err := reader.NextRawPart()
	if err != nil || !storePartType(metadata, "application/json") {
		return false
	}
	valid := s.metadata(metadata)
	closeErr := metadata.Close()
	if !valid || closeErr != nil {
		return false
	}
	media, err := reader.NextRawPart()
	if err != nil || !storePartType(media, "application/octet-stream") {
		return false
	}
	equal := sameStoreBody(media, s.body)
	closeErr = media.Close()
	if !equal || closeErr != nil {
		return false
	}
	_, err = reader.NextRawPart()
	return err == io.EOF
}

func storePartType(part *multipart.Part, want string) bool {
	if len(part.Header) != 1 || len(part.Header.Values("Content-Type")) != 1 {
		return false
	}
	kind, params, err := mime.ParseMediaType(part.Header.Get("Content-Type"))
	if err != nil || kind != want {
		return false
	}
	return len(params) == 0 || len(params) == 1 && want == "application/json" && params["charset"] == "UTF-8"
}

func (s *storeMutation) metadata(body io.Reader) bool {
	expected := map[string]string{"name": s.key, "contentType": "application/octet-stream", "cacheControl": "private, no-store, no-transform", "crc32c": crcBase64(s.body)}
	decoder := json.NewDecoder(io.LimitReader(body, maxJSON+1))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return false
	}
	seen := make(map[string]bool, len(expected))
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok || seen[key] {
			return false
		}
		want, known := expected[key]
		var value string
		if !known || decoder.Decode(&value) != nil || value != want {
			return false
		}
		seen[key] = true
	}
	token, err = decoder.Token()
	return err == nil && token == json.Delim('}') && len(seen) == len(expected) && decoder.Decode(new(any)) == io.EOF
}

// Compare the logical media with its admitted bytes using a bounded window.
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
