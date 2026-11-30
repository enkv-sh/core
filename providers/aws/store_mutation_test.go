package awsprovider

import (
	"bytes"
	"context"
	"enkv.sh/core/contract"
	"errors"
	"fmt"
	"github.com/aws/aws-sdk-go-v2/aws"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type mutationTransport func(*http.Request) (*http.Response, error)

func (f mutationTransport) RoundTrip(r *http.Request) (response *http.Response, err error) {
	if r.Body != nil {
		defer func() { err = errors.Join(err, r.Body.Close()) }()
	}
	return f(r)
}
func mutationStoreConfig() StoreConfig {
	return StoreConfig{Region: "us-east-1", Bucket: "fixture-bucket", ExpectedBucketOwner: "123456789012", Prefix: "enkv/domain", Domain: contract.Hash([]byte("domain")), CredentialRoute: contract.Hash([]byte("route")), Timeout: time.Second, Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
		return aws.Credentials{AccessKeyID: "fixture-access", SecretAccessKey: "fixture-secret"}, nil
	})}
}

// full_only: false
func TestStoreMutationIsVerifiedBeforeTransport(t *testing.T) {
	for _, operation := range []string{"create", "cas", "delete"} {
		for _, damage := range []string{"none", "method", "bucket", "coordinate", "query", "condition", "duplicate-condition", "owner", "host", "checksum", "acl", "body"} {
			if operation == "delete" && (damage == "body" || damage == "checksum") {
				continue
			}
			t.Run(operation+"/"+damage, func(t *testing.T) {
				sends := 0
				s, err := newStore(mutationStoreConfig(), mutationTransport(func(r *http.Request) (*http.Response, error) {
					sends++
					if r.Body != nil {
						if _, err := io.Copy(io.Discard, r.Body); err != nil {
							return nil, err
						}
					}
					return nil, errors.New("lost reply")
				}))
				if err != nil {
					t.Fatal(err)
				}
				original := s.client.Transport
				s.client.Transport = mutationTransport(func(r *http.Request) (*http.Response, error) {
					switch damage {
					case "method":
						r.Method = "PATCH"
					case "bucket":
						r.URL.Path = strings.Replace(r.URL.Path, "fixture-bucket", "another-bucket", 1)
					case "coordinate":
						r.URL.Path += "-other"
					case "query":
						r.URL.RawQuery += "&versionId=other"
					case "condition":
						r.Header.Del("If-Match")
						r.Header.Del("If-None-Match")
					case "duplicate-condition":
						if operation == "create" {
							r.Header.Add("If-None-Match", "*")
						} else {
							r.Header.Add("If-Match", `"other"`)
						}
					case "owner":
						r.Header.Set("X-Amz-Expected-Bucket-Owner", "210987654321")
					case "host":
						r.Host = "other.example"
					case "checksum":
						r.Header.Set("X-Amz-Checksum-Sha256", "AAAA")
					case "acl":
						r.Header.Set("X-Amz-Acl", "public-read")
					case "body":
						if err := r.Body.Close(); err != nil {
							return nil, err
						}
						r.Body = io.NopCloser(bytes.NewBufferString("forged"))
					}
					return original.RoundTrip(r)
				})
				key := fmt.Sprintf("%s/%x/member/0/%x", s.config.Prefix, s.config.Domain, contract.Hash([]byte("object")))
				token := contract.Token{Family: contract.AWS, Value: `"original"`}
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
