package gcp

import (
	"bytes"
	"context"
	"enkv.sh/core/contract"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
)

type mutationTransport func(*http.Request) (*http.Response, error)

func (f mutationTransport) RoundTrip(r *http.Request) (response *http.Response, err error) {
	if r.Body != nil {
		defer func() { err = errors.Join(err, r.Body.Close()) }()
	}
	return f(r)
}

type mutationCredential struct{}

func (mutationCredential) Token(context.Context) (string, error) { return "fixture-token", nil }

// full_only: false
func TestStoreMutationIsVerifiedBeforeTransport(t *testing.T) {
	for _, operation := range []string{"create", "cas", "delete"} {
		for _, damage := range []string{"none", "method", "bucket", "coordinate", "condition", "duplicate-condition", "query", "host", "metadata", "duplicate-metadata", "media", "checksum", "extra-part"} {
			if operation == "delete" && (damage == "metadata" || damage == "duplicate-metadata" || damage == "media" || damage == "checksum" || damage == "extra-part") {
				continue
			}
			t.Run(operation+"/"+damage, func(t *testing.T) {
				sends := 0
				client := makeClient(mutationTransport(func(r *http.Request) (*http.Response, error) {
					sends++
					if r.Body != nil {
						if _, err := io.Copy(io.Discard, r.Body); err != nil {
							return nil, err
						}
					}
					return nil, errors.New("lost reply")
				}), mutationCredential{})
				cfg := StoreConfig{Client: client, Domain: contract.Hash([]byte("domain")), Region: "us-central1", Endpoint: "https://storage.us-central1.rep.googleapis.com/storage/v1/", Bucket: "fixture-bucket", Prefix: "fixture", CredentialRoute: "fixture-route"}
				s, err := NewStore(t.Context(), cfg)
				if err != nil {
					t.Fatal(err)
				}
				original := client.http.Transport
				client.http.Transport = mutationTransport(func(r *http.Request) (*http.Response, error) {
					switch damage {
					case "method":
						r.Method = "PATCH"
					case "bucket":
						r.URL.Path = strings.Replace(r.URL.Path, "fixture-bucket", "another-bucket", 1)
						r.URL.RawPath = ""
					case "coordinate":
						if operation == "delete" {
							r.URL.Path += "-other"
							r.URL.RawPath = ""
						} else {
							r.URL.Path += "/other"
						}
					case "condition":
						q := r.URL.Query()
						q.Del("ifGenerationMatch")
						r.URL.RawQuery = q.Encode()
					case "duplicate-condition":
						q := r.URL.Query()
						q.Add("ifGenerationMatch", "0")
						r.URL.RawQuery = q.Encode()
					case "query":
						r.URL.RawQuery += "&predefinedAcl=publicRead"
					case "host":
						r.Host = "other.example"
					case "metadata", "duplicate-metadata", "media", "checksum", "extra-part":
						raw, err := io.ReadAll(r.Body)
						if err != nil {
							return nil, err
						}
						if err := r.Body.Close(); err != nil {
							return nil, err
						}
						switch damage {
						case "metadata":
							raw = bytes.Replace(raw, []byte("private, no-store, no-transform"), []byte("public,max-age=3600"), 1)
						case "duplicate-metadata":
							raw = bytes.Replace(raw, []byte(`"name":`), []byte(`"name":"forged","name":`), 1)
						case "media":
							raw = bytes.Replace(raw, []byte("frozen"), []byte("forged"), 1)
						case "checksum":
							raw = bytes.Replace(raw, []byte(crcBase64([]byte("frozen"))), []byte("AAAAAA=="), 1)
						case "extra-part":
							raw = append(raw, []byte("extra physical bytes")...)
						}
						r.Body = io.NopCloser(bytes.NewReader(raw))
						r.ContentLength = int64(len(raw))
						r.Header.Set("Content-Length", strconv.Itoa(len(raw)))
					}
					return original.RoundTrip(r)
				})
				key := fmt.Sprintf("%s/%x/member/0/%x", cfg.Prefix, cfg.Domain, contract.Hash([]byte("object")))
				token := contract.Token{Family: contract.GCP, Value: "23"}
				var got contract.WriteResult
				switch operation {
				case "create":
					got = s.Create(t.Context(), key, []byte("frozen"))
				case "cas":
					got = s.CompareAndSwap(t.Context(), s.descriptor.HeadKey, token, []byte("frozen"))
				case "delete":
					got = s.DeleteIfToken(t.Context(), key, token)
				}
				if damage == "none" {
					if sends != 1 || got.Status != contract.WriteUnknown || got.NotSent {
						t.Fatalf("lost send outcome=%+v sends=%d", got, sends)
					}
				} else if sends != 0 || !got.NotSent || got.Status != contract.WriteUnknown {
					t.Fatalf("unverified mutation outcome=%+v sends=%d", got, sends)
				}
			})
		}
	}
}
