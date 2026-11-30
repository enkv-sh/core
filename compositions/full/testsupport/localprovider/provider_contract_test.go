//go:build darwin || linux

package localprovider_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	core "enkv.sh/core"
	"enkv.sh/core/contract"
	"enkv.sh/core/format"
	enkvcrypto "enkv.sh/crypto"
)

const localProviderCode contract.Family = 112
const localPrefix = "independent-local"
const localSigningSelector = "local-signing:key#authority"
const localEncryptionSelector = "local-custody:key#authority"

type localStoredObject struct {
	Body     []byte
	Sequence uint64
}
type localStoredState struct {
	Sequence uint64
	Objects  map[string]localStoredObject
}

type localProviderComposition struct {
	directory string
	contracts contract.ProviderContracts
	checks    contract.ProviderChecks
	domain    contract.ID
}

func newLocalProviderComposition(directory string, domain contract.ID) (*localProviderComposition, error) {
	c := &localProviderComposition{directory: directory, domain: domain}
	c.contracts.Code = localProviderCode
	for kind, target := range map[contract.ProviderContractKind]*contract.ID{contract.StoreContract: &c.contracts.Store, contract.TrustContract: &c.contracts.Trust, contract.KMSContract: &c.contracts.KMS} {
		id, err := contract.ProviderContractID(kind, "independent-local-fixture/v1", 1)
		if err != nil {
			return nil, err
		}
		*target = id
	}
	codec := contract.StoreCodec{
		PublicFields: func(s contract.StoreConfiguration) ([][2]string, bool) {
			if s.Provider != localProviderCode || s.StoreContractID != c.contracts.Store || s.Location != c.location() || s.Owner != "local-owner!" {
				return nil, false
			}
			return [][2]string{{"rack_label", "local-rack-17"}, {"owner_label", "public operator"}}, true
		},
		ValidateLocation: func(v contract.StoreLocation) bool {
			return v.Provider == localProviderCode && v.Contracts == c.contracts && v.Location == c.location() && v.Owner == "local-owner!" && v.PrefixBeforeHEAD == localPrefix && v.ExpectedOwner == "" && v.OwnerGuardRequired
		},
		MatchConfiguration: func(v contract.StoreLocation, s contract.StoreConfiguration) bool {
			return s.Provider == localProviderCode && s.StoreContractID == c.contracts.Store && s.Location == v.Location && s.Owner == v.Owner
		},
		DecodeConfiguration: func(s contract.StoreConfiguration) (contract.StoreLocation, bool) {
			if s.Provider != localProviderCode || s.StoreContractID != c.contracts.Store || s.Location != c.location() || s.Owner != "local-owner!" {
				return contract.StoreLocation{}, false
			}
			return c.candidateLocation(), true
		},
	}
	checks, err := contract.NewProviderChecks(c.contracts, c.identities, localTokenValid, codec, func(selector string, signing bool) bool {
		if signing {
			return selector == localSigningSelector
		}
		return selector == localEncryptionSelector
	})
	if err != nil {
		return nil, err
	}
	c.checks = checks
	return c, nil
}

func (c *localProviderComposition) location() string { return "local-object-grid!" + c.directory }
func (c *localProviderComposition) candidateLocation() contract.StoreLocation {
	return contract.StoreLocation{Contracts: c.contracts, Checks: c.checks, Provider: localProviderCode, Location: c.location(), Owner: "local-owner!", PrefixBeforeHEAD: localPrefix, OwnerGuardRequired: true}
}
func (c *localProviderComposition) configuration() contract.StoreConfiguration {
	return contract.StoreConfiguration{Provider: localProviderCode, ConstructionProfile: contract.StoreConstructionProfile, StoreContractID: c.contracts.Store, DomainID: c.domain, Location: c.location(), Owner: "local-owner!"}
}
func (c *localProviderComposition) store() (*localProviderStore, error) {
	id, err := contract.StoreConfigurationID(c.configuration())
	if err != nil {
		return nil, err
	}
	d := contract.Descriptor{Contracts: c.contracts, Checks: c.checks, Family: localProviderCode, Identity: id, Coordinate: contract.Hash([]byte(c.location() + "/control")), NonBody: contract.Hash([]byte("local-file-lock-and-atomic-replace/v1")), Prefix: localPrefix, HeadKey: localPrefix + "/HEAD"}
	if !d.Valid() {
		return nil, contract.ErrRecord
	}
	return &localProviderStore{composition: c, descriptor: d}, nil
}

func localToken(sequence uint64) contract.Token {
	b := []byte{0, 255}
	b = binary.BigEndian.AppendUint64(b, sequence)
	return contract.Token{Family: localProviderCode, Value: string(b)}
}
func localTokenValid(v string) bool {
	return len(v) == 10 && v[0] == 0 && v[1] == 255 && binary.BigEndian.Uint64([]byte(v)[2:]) != 0
}

type localProviderStore struct {
	composition *localProviderComposition
	descriptor  contract.Descriptor
	writes      atomic.Uint64
}

func (s *localProviderStore) Descriptor() contract.Descriptor { return s.descriptor }
func (s *localProviderStore) StoreConfiguration() contract.StoreConfiguration {
	return s.composition.configuration()
}

func (s *localProviderStore) withState(write bool, visit func(*localStoredState) error) (err error) {
	lock, err := os.OpenFile(filepath.Join(s.composition.directory, "store.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, lock.Close()) }()
	mode := syscall.LOCK_SH
	if write {
		mode = syscall.LOCK_EX
	}
	if err = syscall.Flock(int(lock.Fd()), mode); err != nil {
		return err
	}
	defer func() { err = errors.Join(err, syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)) }()
	state := localStoredState{Objects: map[string]localStoredObject{}}
	path := filepath.Join(s.composition.directory, "objects.json")
	body, readErr := os.ReadFile(path)
	if readErr == nil {
		if len(body) > 16<<20 {
			return contract.ErrRecordCapacity
		}
		if err = json.Unmarshal(body, &state); err != nil {
			return err
		}
		if state.Objects == nil {
			return contract.ErrRecord
		}
	} else if !errors.Is(readErr, os.ErrNotExist) {
		return readErr
	}
	if err = visit(&state); err != nil || !write {
		return err
	}
	body, err = json.Marshal(state)
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(s.composition.directory, ".objects-")
	if err != nil {
		return err
	}
	name := file.Name()
	defer func() {
		if removeErr := os.Remove(name); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			err = errors.Join(err, removeErr)
		}
	}()
	_, writeErr := file.Write(body)
	syncErr := file.Sync()
	closeErr := file.Close()
	if err = errors.Join(writeErr, syncErr, closeErr); err != nil {
		return err
	}
	if err = os.Rename(name, path); err != nil {
		return err
	}
	directory, err := os.Open(s.composition.directory)
	if err != nil {
		return err
	}
	return errors.Join(directory.Sync(), directory.Close())
}

func (s *localProviderStore) Read(ctx context.Context, key string, limit uint32) contract.ReadResult {
	if ctx == nil || ctx.Err() != nil {
		return contract.ReadResult{Status: contract.ReadUnavailable, Reason: contract.ReasonTransport}
	}
	out := contract.ReadResult{Status: contract.ReadMissing}
	err := s.withState(false, func(state *localStoredState) error {
		row, ok := state.Objects[key]
		if !ok {
			return nil
		}
		if len(row.Body) == 0 || uint64(len(row.Body)) > uint64(limit) {
			out = contract.ReadResult{Status: contract.ReadInvalid, Reason: contract.ReasonLimit}
			return nil
		}
		out = contract.ReadResult{Status: contract.ReadOK, Body: bytes.Clone(row.Body), Token: localToken(row.Sequence)}
		return nil
	})
	if err != nil {
		return contract.ReadResult{Status: contract.ReadUnavailable, Reason: contract.ReasonTransport}
	}
	return out
}
func (s *localProviderStore) Create(ctx context.Context, key string, body []byte) contract.WriteResult {
	if key == s.descriptor.HeadKey {
		return contract.WriteResult{Status: contract.WriteRefused, Reason: contract.ReasonConstruction, NotSent: true}
	}
	return s.mutate(ctx, key, contract.Token{}, body, false)
}
func (s *localProviderStore) CreateHead(ctx context.Context, q contract.HeadCreateRequest) contract.WriteResult {
	if !q.Valid() || q.Descriptor() != s.descriptor {
		return contract.WriteResult{Status: contract.WriteRefused, Reason: contract.ReasonConstruction, NotSent: true}
	}
	return s.mutate(ctx, s.descriptor.HeadKey, contract.Token{}, q.Body(), false)
}
func (s *localProviderStore) CompareAndSwap(ctx context.Context, key string, token contract.Token, body []byte) contract.WriteResult {
	if key != s.descriptor.HeadKey || !s.descriptor.AcceptsToken(token) {
		return contract.WriteResult{Status: contract.WriteRefused, Reason: contract.ReasonConstruction, NotSent: true}
	}
	return s.mutate(ctx, key, token, body, false)
}
func (s *localProviderStore) DeleteIfToken(ctx context.Context, key string, token contract.Token) contract.WriteResult {
	if key == s.descriptor.HeadKey || !s.descriptor.AcceptsToken(token) {
		return contract.WriteResult{Status: contract.WriteRefused, Reason: contract.ReasonConstruction, NotSent: true}
	}
	return s.mutate(ctx, key, token, nil, true)
}
func (s *localProviderStore) mutate(ctx context.Context, key string, token contract.Token, body []byte, remove bool) contract.WriteResult {
	if ctx == nil || ctx.Err() != nil || len(body) > contract.MaxRequiredSupportPageLength || !remove && len(body) == 0 {
		return contract.WriteResult{Status: contract.WriteRefused, Reason: contract.ReasonConstruction, NotSent: true}
	}
	out := contract.WriteResult{Status: contract.WritePrecondition, Reason: contract.ReasonCondition}
	err := s.withState(true, func(state *localStoredState) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		previous, found := state.Objects[key]
		if token.Value == "" && found || token.Value != "" && (!found || token != localToken(previous.Sequence)) {
			return nil
		}
		state.Sequence++
		if remove {
			delete(state.Objects, key)
		} else {
			state.Objects[key] = localStoredObject{Body: bytes.Clone(body), Sequence: state.Sequence}
		}
		out = contract.WriteResult{Status: contract.WriteAcknowledged}
		s.writes.Add(1)
		return nil
	})
	if err != nil {
		return contract.WriteResult{Status: contract.WriteUnknown, Reason: contract.ReasonTransport}
	}
	return out
}

type localCandidate struct {
	store   *localProviderStore
	guarded int
}

func (c localCandidate) CandidateLocation() contract.StoreLocation {
	return c.store.composition.candidateLocation()
}
func (c localCandidate) ReadHEAD(ctx context.Context) contract.ReadResult {
	return c.store.Read(ctx, c.store.descriptor.HeadKey, contract.MaxHeadLength)
}
func (c *localCandidate) ReadHEADGuarded(ctx context.Context, owner string) contract.ReadResult {
	c.guarded++
	if owner != c.store.StoreConfiguration().Owner || owner == "" {
		return contract.ReadResult{Status: contract.ReadInvalid, Reason: contract.ReasonConstruction}
	}
	return c.ReadHEAD(ctx)
}

func (c localCandidate) ReadConfiguration(ctx context.Context, domain, id contract.ID) contract.ReadResult {
	key, err := contract.StoreConfigurationKeyForID(localProviderCode, localPrefix, domain, id)
	if err != nil {
		return contract.ReadResult{Status: contract.ReadInvalid}
	}
	return c.store.Read(ctx, key, contract.MaxStoreConfigurationLength)
}
func (c localCandidate) ReadRoot(ctx context.Context, ref contract.Ref) contract.ReadResult {
	key, err := format.Key(localPrefix, ref)
	if err != nil {
		return contract.ReadResult{Status: contract.ReadInvalid}
	}
	return c.store.Read(ctx, key, ref.Length)
}

type localPublicReader struct{ store *localProviderStore }

func (r *localPublicReader) Read(ctx context.Context, key string, limit uint32) contract.ReadResult {
	return r.store.Read(ctx, key, limit)
}
func (r *localPublicReader) Descriptor() contract.Descriptor { return r.store.Descriptor() }
func (r *localPublicReader) StoreConfiguration() contract.StoreConfiguration {
	return r.store.StoreConfiguration()
}
func (r *localPublicReader) Close() {}

type localTrust struct {
	contracts             contract.ProviderContracts
	key                   *ecdsa.PrivateKey
	public                []byte
	signs, qualifications int
}

func (t *localTrust) Identity() contract.ID {
	return contract.Hash(append([]byte("local-trust/v1:"), t.public...))
}
func (t *localTrust) Family() contract.Family { return localProviderCode }
func (t *localTrust) UsageProfile() contract.TrustUsageProfile {
	return contract.TrustUsageProfile{ContractID: t.contracts.Trust, PublicReadLimit: 2, SigningLimit: 1}
}
func (t *localTrust) Sign(ctx context.Context, q contract.SignRequest) contract.SignResult {
	if ctx == nil || ctx.Err() != nil || t.key == nil || !q.Valid() || !contract.SigningPurposeAllowed(contract.NormalSigningRole, q.Purpose()) {
		return contract.SignResult{Reason: contract.ReasonProof}
	}
	t.signs++
	digest := q.Digest()
	signature, err := ecdsa.SignASN1(rand.Reader, t.key, digest[:])
	if err != nil {
		return contract.SignResult{Reason: contract.ReasonProof}
	}
	return contract.SignResult{Signature: signature}
}
func (t *localTrust) QualifySigningBinding(ctx context.Context, b contract.PublicSigningBinding) contract.SigningQualificationResult {
	if ctx == nil || ctx.Err() != nil || b.Provider != localProviderCode || b.Role != contract.NormalSigningRole || b.Binding.Trust != t.Identity() || b.KeySelector != localSigningSelector || !bytes.Equal(b.SPKI, t.public) {
		return contract.SigningQualificationResult{Reason: contract.ReasonProof}
	}
	if _, err := x509.ParsePKIXPublicKey(t.public); err != nil {
		return contract.SigningQualificationResult{Reason: contract.ReasonProof}
	}
	digest, err := contract.SigningBindingDigest(b)
	if err != nil {
		return contract.SigningQualificationResult{Reason: contract.ReasonProof}
	}
	t.qualifications++
	return contract.SigningQualificationResult{TargetRole: contract.NormalSignerTarget, SigningBindingDigest: digest, Provider: localProviderCode, Qualified: 1}
}
func (t *localTrust) SignScoped(ctx context.Context, q contract.SignRequest, b contract.PublicSigningBinding, scope contract.TrustUsageScope) contract.SignResult {
	out := contract.SignResult{Reason: contract.ReasonProof}
	counts := contract.UseCounts{}
	if bytes.Equal(b.SPKI, t.public) && b.KeySelector == localSigningSelector && scope.Operation == contract.TrustSigning && scope.RequestDigest == q.Digest() && scope.SigningPurpose == q.Purpose() && contract.TrustScopeMatchesBinding(scope, t.contracts.Trust, b) {
		out = t.Sign(ctx, q)
		if out.Reason == contract.ReasonNone {
			counts.Completed = 1
		}
	}
	out.Usage = &contract.TrustUsageRecord{Scope: scope, Uses: []contract.TrustUse{{Kind: contract.TrustPrivateSigning, Counts: counts}}}
	return out
}
func (t *localTrust) QualifySigningBindingScoped(ctx context.Context, b contract.PublicSigningBinding, scope contract.TrustUsageScope) contract.SigningQualificationResult {
	out := contract.SigningQualificationResult{Reason: contract.ReasonProof}
	counts := contract.UseCounts{}
	if scope.Operation == contract.TrustPublicQualification && contract.TrustScopeMatchesBinding(scope, t.contracts.Trust, b) {
		out = t.QualifySigningBinding(ctx, b)
		if out.Qualified == 1 && out.Reason == contract.ReasonNone {
			counts.Completed = 1
		}
	}
	out.Usage = &contract.TrustUsageRecord{Scope: scope, Uses: []contract.TrustUse{{Kind: contract.TrustPublicKeyRead, Counts: counts}}}
	return out
}

func (c *localProviderComposition) identity(b contract.KMSBinding) (contract.KMSIdentityFacts, error) {
	if b.Provider != localProviderCode || b.KeySelector != localEncryptionSelector {
		return contract.KMSIdentityFacts{}, contract.ErrRecord
	}
	digest, err := contract.PublicBindingDigest(b)
	if err != nil {
		return contract.KMSIdentityFacts{}, err
	}
	inputDigest, err := contract.KMSIdentityInputDigest(b)
	if err != nil {
		return contract.KMSIdentityFacts{}, err
	}
	scoped := func(kind string, value []byte) contract.ID {
		body := append([]byte(kind+"\x00"), c.contracts.KMS[:]...)
		body = binary.BigEndian.AppendUint32(body, uint32(len(value)))
		body = append(body, value...)
		return contract.Hash(body)
	}
	return contract.KMSIdentityFacts{ContractID: c.contracts.KMS, IdentityInputDigest: inputDigest, RuleID: scoped("local-identity-rule/v1", []byte("exact-selector-and-material")), BindingDigest: digest, ParentID: scoped("local-parent/v1", []byte(b.KeySelector)), MaterialID: scoped("local-material/v1", b.SPKI)}, nil
}
func (c *localProviderComposition) identities(a, b contract.KMSBinding) (contract.KMSIdentityPair, error) {
	left, err := c.identity(a)
	if err != nil {
		return contract.KMSIdentityPair{}, err
	}
	right, err := c.identity(b)
	return contract.KMSIdentityPair{Left: left, Right: right, Comparable: err == nil}, err
}

type localKeyAccess struct {
	composition               *localProviderComposition
	key                       *rsa.PrivateKey
	binding                   contract.KMSBinding
	publicCalls, privateCalls int
}

func (k *localKeyAccess) Family() contract.Family { return localProviderCode }
func (k *localKeyAccess) CredentialRoute() contract.ID {
	return contract.Hash([]byte("local-custody-route/v1"))
}
func (k *localKeyAccess) QualificationProfile() contract.KeyQualificationProfile {
	return contract.KeyQualificationProfile{ContractID: k.composition.contracts.KMS, PublicReadLimit: 2}
}
func (k *localKeyAccess) DecodeKMSIdentities(a, b contract.KMSBinding) (contract.KMSIdentityPair, error) {
	return k.composition.identities(a, b)
}
func (k *localKeyAccess) Qualify(ctx context.Context, b contract.KMSBinding) enkvcrypto.KeyResult {
	if ctx == nil || ctx.Err() != nil {
		return enkvcrypto.KeyResult{Status: enkvcrypto.KeyCancelled}
	}
	digest, err := contract.PublicBindingDigest(b)
	expected, expectedErr := contract.PublicBindingDigest(k.binding)
	if err != nil || expectedErr != nil || digest != expected {
		return enkvcrypto.KeyResult{Status: enkvcrypto.KeyInvalid}
	}
	identity, err := k.composition.identity(b)
	if err != nil {
		return enkvcrypto.KeyResult{Status: enkvcrypto.KeyInvalid}
	}
	k.publicCalls++
	return enkvcrypto.KeyResult{Status: enkvcrypto.KeyOK, Uses: enkvcrypto.KeyUses{Completed: 1}, Facts: contract.KeyQualificationFacts{Identity: identity, Generation: contract.Hash([]byte("local-authority-generation/1")), Fingerprint: b.Fingerprint, WrapProfile: b.WrapProfile, ProtectionClass: b.ProtectionClass}}
}
func (k *localKeyAccess) Decrypt(ctx context.Context, b contract.KMSBinding, ciphertext []byte, length uint16) enkvcrypto.PrivateResult {
	if ctx == nil || ctx.Err() != nil || k.key == nil || b.KeySelector != localEncryptionSelector || len(ciphertext) != 384 || (length != 68 && length != 100) {
		return enkvcrypto.PrivateResult{Status: enkvcrypto.KeyInvalid}
	}
	digest, err := contract.PublicBindingDigest(b)
	expected, expectedErr := contract.PublicBindingDigest(k.binding)
	if err != nil || expectedErr != nil || digest != expected {
		return enkvcrypto.PrivateResult{Status: enkvcrypto.KeyInvalid}
	}
	k.privateCalls++
	packet, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, k.key, ciphertext, nil)
	if err != nil || len(packet) != int(length) {
		clear(packet)
		return enkvcrypto.PrivateResult{Status: enkvcrypto.KeyAuthenticationFailed, Uses: enkvcrypto.KeyUses{Failed: 1}}
	}
	if ctx.Err() != nil {
		clear(packet)
		return enkvcrypto.PrivateResult{Status: enkvcrypto.KeyCancelled, Uses: enkvcrypto.KeyUses{Completed: 1}}
	}
	return enkvcrypto.PrivateResult{Status: enkvcrypto.KeyOK, Uses: enkvcrypto.KeyUses{Completed: 1}, Packet: packet}
}

type localPublicFacts struct {
	Domain, Revision, Snapshot contract.ID
	SigningPublic              []byte
	Descriptor                 []byte
}

func localArtifactSink(directory string, kind uint8) core.InitializationArtifactSink {
	return func(ctx context.Context, id contract.ID, body []byte) (contract.GenesisArtifactFact, error) {
		if ctx.Err() != nil {
			return contract.GenesisArtifactFact{}, ctx.Err()
		}
		path := filepath.Join(directory, fmt.Sprintf("artifact-%d", kind))
		file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return contract.GenesisArtifactFact{}, err
		}
		_, writeErr := file.Write(body)
		syncErr := file.Sync()
		closeErr := file.Close()
		if err = errors.Join(writeErr, syncErr, closeErr); err != nil {
			return contract.GenesisArtifactFact{}, err
		}
		read, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(read, body) {
			return contract.GenesisArtifactFact{}, contract.ErrRecord
		}
		return contract.GenesisArtifactFact{Kind: kind, ArtifactID: id, BodyDigest: contract.Hash(body), BodyLength: uint64(len(body)), DurabilityProfile: 1, Outcome: 1}, nil
	}
}

func createLocalProvider(t *testing.T, ctx context.Context, directory string) {
	allocation, err := core.AllocateInitialization(0, false)
	if err != nil {
		t.Fatal(err)
	}
	ids := allocation.Identities()
	composition, err := newLocalProviderComposition(directory, ids.DomainID)
	if err != nil {
		t.Fatal(err)
	}
	store, err := composition.store()
	if err != nil {
		t.Fatal(err)
	}
	signing, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public, err := x509.MarshalPKIXPublicKey(&signing.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	trust := &localTrust{contracts: composition.contracts, key: signing, public: public}
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	binding := contract.KMSBinding{BindingID: ids.Authority.Encryption.BindingID, BindingIncarnationID: ids.Authority.Encryption.BindingIncarnationID, BindingSerial: 1, Provider: localProviderCode, WrapProfile: contract.RSAOAEPWrapProfile, ProtectionClass: contract.SoftwareProtection, KeySelector: localEncryptionSelector, SPKI: spki, Fingerprint: contract.Hash(spki)}
	route := &localKeyAccess{composition: composition, key: key, binding: binding}
	descriptor := contract.GenesisDescriptorCore{InitID: ids.InitID, DomainID: ids.DomainID, DescriptorArtifactID: ids.DescriptorArtifactID, ManifestArtifactID: ids.ManifestArtifactID, Provider: localProviderCode, StoreID: store.descriptor.Identity, CoordinateID: store.descriptor.Coordinate, NonBodyID: store.descriptor.NonBody, TrustID: trust.Identity(), InterpretationID: composition.contracts.InterpretationID(), TrustInterpretationID: composition.contracts.TrustInterpretationID(), CompatibilityID: contract.CompatibilityID(), CryptoSupportID: composition.contracts.CryptoSupportID(), AuthorityRecipientID: ids.Authority.RecipientID, Recipients: []contract.RecipientRecord{{RecipientID: ids.Authority.RecipientID, Status: contract.CurrentRecipient, DisplayName: "local authority", CurrentBinding: &binding}}}
	descriptor.NormalSigning = contract.PublicSigningBinding{Schema: contract.PublicSigningBindingSchema, Role: contract.NormalSigningRole, Provider: localProviderCode, SigningProfile: contract.P256SigningProfile, BindingID: ids.NormalSigning.BindingID, KeySelector: localSigningSelector, SPKI: public, Fingerprint: contract.Hash(public), Binding: contract.BindingSubject{Domain: ids.DomainID, Coordinate: store.descriptor.Coordinate, Store: store.descriptor.Identity, Trust: trust.Identity(), PublicKey: contract.Hash(public), Interpretation: composition.contracts.InterpretationID(), ControlIncarnationID: ids.NormalSigning.ControlIncarnationID, Epoch: 1}}
	installation := core.InitializationInstallation{Descriptor: descriptor, Store: store, Normal: trust, CompositionID: contract.Hash([]byte("local-compiled-composition/v1")), SetupDigest: contract.Hash([]byte("local-init-setup/v1")), PersistDescriptor: localArtifactSink(directory, 1), PersistManifest: localArtifactSink(directory, 2), CloseInstalled: func() {}, AdmitCustody: func(ctx context.Context, q contract.CryptoQualifyInitKeysRequest) (contract.Crypto, func(), error) {
		runtime, err := enkvcrypto.New(composition.contracts, []enkvcrypto.KeyAccess{route})
		if err != nil {
			return nil, nil, err
		}
		deadline, ok := ctx.Deadline()
		if !ok {
			runtime.Close()
			return nil, nil, contract.ErrRecord
		}
		routes := map[contract.ID]contract.ID{binding.BindingID: route.CredentialRoute()}
		custody, err := enkvcrypto.NewInitializationCustody(runtime, q, routes, routes, deadline)
		if err != nil {
			runtime.Close()
			return nil, nil, err
		}
		return custody, func() { custody.Close(); runtime.Close() }, nil
	}}
	engine, err := core.NewInstalledInitializer(allocation, installation)
	if err != nil {
		t.Fatal("install local provider", err)
	}
	result := engine.Initialize(ctx)
	engine.Close()
	if result.Result.Outcome != core.ObservedCurrent || result.Payload == nil || result.PublicBasis == nil || trust.signs == 0 || trust.qualifications == 0 || route.publicCalls == 0 || route.privateCalls == 0 {
		t.Fatalf("real local-provider initialization refused: result=%+v signing=%d qualification=%d KMS=%d/%d", result.Result, trust.signs, trust.qualifications, route.publicCalls, route.privateCalls)
	}
	head := store.Read(ctx, store.descriptor.HeadKey, contract.MaxHeadLength)
	if head.Status != contract.ReadOK || !localTokenValid(head.Token.Value) || strings.HasPrefix(head.Token.Value, "\"") {
		t.Fatal("local binary HEAD token lost")
	}
	facts := localPublicFacts{Domain: ids.DomainID, Revision: result.Payload.HeadRevisionID, Snapshot: result.Payload.SnapshotID, SigningPublic: public, Descriptor: result.PublicBasis.Descriptor}
	body, err := json.Marshal(facts)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(directory, "public.json"), body, 0600); err != nil {
		t.Fatal(err)
	}
}

type noSecretVerifier struct{ calls *int }

func (v noSecretVerifier) Verify(context.Context, contract.ConsumerSelection) contract.CryptoResultCode {
	*v.calls++
	return contract.CryptoInvalidAdmission
}
func (noSecretVerifier) Close() {}

func reopenLocalProvider(t *testing.T, ctx context.Context, directory string, wrongAnchor bool) {
	body, err := os.ReadFile(filepath.Join(directory, "public.json"))
	if err != nil {
		t.Fatal(err)
	}
	var facts localPublicFacts
	if err = json.Unmarshal(body, &facts); err != nil {
		t.Fatal(err)
	}
	composition, err := newLocalProviderComposition(directory, facts.Domain)
	if err != nil {
		t.Fatal(err)
	}
	store, err := composition.store()
	if err != nil {
		t.Fatal(err)
	}
	// This independent process has no private key or private key file.
	trust := &localTrust{contracts: composition.contracts, public: facts.SigningPublic}
	if wrongAnchor {
		other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		trust.public, err = x509.MarshalPKIXPublicKey(&other.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
	}
	verifications := 0
	candidate := &localCandidate{store: store}
	engine, err := core.NewInstalledReconstruction(core.ReconstructionInstallation{Candidate: candidate, Normal: trust, ExpectedDomain: facts.Domain, Construct: func(_ context.Context, configuration contract.StoreConfiguration) (core.PublicSelectedReader, core.Result) {
		location, ok := composition.checks.DecodeStoreConfiguration(configuration)
		if !ok || location.Location != composition.location() || location.PrefixBeforeHEAD != localPrefix {
			return nil, core.Result{Outcome: core.AdmissionRefused, Reason: core.ConstructionMismatch}
		}
		return &localPublicReader{store}, core.Result{}
	}, Verify: func(context.Context, contract.ReconstructionVerificationPins, time.Time) (core.ReconstructionVerifier, error) {
		return noSecretVerifier{&verifications}, nil
	}, CloseInstalled: func() {}})
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	projection, result := engine.Reconstruct(ctx)
	if wrongAnchor {
		if projection != nil {
			projection.Close()
			t.Fatal("unrelated local signing resource authenticated the cell")
		}
		if result.Outcome != core.IntegrityFailure || candidate.guarded != 0 || store.writes.Load() != 0 || trust.signs != 0 || verifications != 0 {
			t.Fatalf("wrong-anchor refusal crossed its boundary: %+v", result)
		}
		return
	}
	if projection == nil || result.Outcome != core.ObservedCurrent || result.ObservedRevision != facts.Revision || result.ObservedSnapshotID != facts.Snapshot {
		t.Fatalf("cold local-provider reopen refused: %+v", result)
	}
	defer projection.Close()
	if candidate.guarded != 1 || trust.signs != 0 || trust.qualifications == 0 || store.writes.Load() != 0 || verifications != 0 {
		t.Fatal("public reopen entered private/effect route")
	}
	provenance, ok := projection.Provenance()
	if !ok || !localTokenValid(provenance.HEADToken.Value) {
		t.Fatal("binary token provenance lost")
	}
	basis, err := projection.CopyPublicBasis(ctx)
	if err != nil || len(basis.SigningAnchor) == 0 || projection.PartCount() < 3 {
		t.Fatal("complete independent public basis unavailable", err)
	}
}

// full_only: false
func TestLocalProviderCreatesAndReopensInFreshProcess(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	role := os.Getenv("ENKV_LOCAL_PROVIDER_ROLE")
	if role != "" {
		directory := os.Getenv("ENKV_LOCAL_PROVIDER_DIRECTORY")
		if directory == "" {
			t.Fatal("missing local fixture directory")
		}
		switch role {
		case "create":
			createLocalProvider(t, ctx, directory)
		case "reopen":
			reopenLocalProvider(t, ctx, directory, false)
		case "wrong-anchor":
			reopenLocalProvider(t, ctx, directory, true)
		default:
			t.Fatal("unknown local fixture role")
		}
		return
	}
	directory := t.TempDir()
	for _, child := range []string{"create", "reopen", "wrong-anchor"} {
		command := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestLocalProviderCreatesAndReopensInFreshProcess$", "-test.count=1", "-test.v")
		command.Env = append(os.Environ(), "ENKV_LOCAL_PROVIDER_ROLE="+child, "ENKV_LOCAL_PROVIDER_DIRECTORY="+directory)
		output, err := command.CombinedOutput()
		if err != nil || !bytes.Contains(output, []byte("--- PASS: TestLocalProviderCreatesAndReopensInFreshProcess")) {
			t.Fatalf("local provider %s process failed: %v\n%s", child, err, output)
		}
	}
}

// full_only: false
func TestLocalProviderBinaryTokenCASAndConditionalDelete(t *testing.T) {
	composition, err := newLocalProviderComposition(t.TempDir(), contract.Hash([]byte("local-domain")))
	if err != nil {
		t.Fatal(err)
	}
	store, err := composition.store()
	if err != nil {
		t.Fatal(err)
	}
	if out := store.mutate(t.Context(), store.descriptor.HeadKey, contract.Token{}, []byte("initial"), false); out.Status != contract.WriteAcknowledged {
		t.Fatal(out)
	}
	read := store.Read(t.Context(), store.descriptor.HeadKey, 100)
	if !localTokenValid(read.Token.Value) {
		t.Fatal("invalid binary token")
	}
	var wait sync.WaitGroup
	results := make(chan contract.WriteResult, 2)
	for _, body := range []string{"candidate-a", "candidate-b"} {
		wait.Add(1)
		go func(body string) {
			defer wait.Done()
			results <- store.CompareAndSwap(t.Context(), store.descriptor.HeadKey, read.Token, []byte(body))
		}(body)
	}
	wait.Wait()
	close(results)
	wins, stale := 0, 0
	for result := range results {
		switch result.Status {
		case contract.WriteAcknowledged:
			wins++
		case contract.WritePrecondition:
			stale++
		default:
			t.Fatal(result)
		}
	}
	if wins != 1 || stale != 1 {
		t.Fatal("local CAS lost predecessor guard", wins, stale)
	}
	selected := store.Read(t.Context(), store.descriptor.HeadKey, 100)
	if string(selected.Body) != "candidate-a" && string(selected.Body) != "candidate-b" || selected.Token == read.Token {
		t.Fatal("local selection bytes/token mismatch")
	}
	key := "local-object"
	if out := store.Create(t.Context(), key, []byte("owned")); out.Status != contract.WriteAcknowledged {
		t.Fatal(out)
	}
	object := store.Read(t.Context(), key, 100)
	if out := store.DeleteIfToken(t.Context(), key, read.Token); out.Status != contract.WritePrecondition {
		t.Fatal("foreign token deleted local object", out)
	}
	if out := store.DeleteIfToken(t.Context(), key, object.Token); out.Status != contract.WriteAcknowledged {
		t.Fatal(out)
	}
	if out := store.Read(t.Context(), key, 100); out.Status != contract.ReadMissing {
		t.Fatal("deleted local object remains readable")
	}
}

// full_only: false
func TestLocalProviderPublicDisplayNeedsNoCoreFields(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	directory := t.TempDir()
	createLocalProvider(t, ctx, directory)
	body, err := os.ReadFile(filepath.Join(directory, "public.json"))
	if err != nil {
		t.Fatal(err)
	}
	var facts localPublicFacts
	if err = json.Unmarshal(body, &facts); err != nil {
		t.Fatal(err)
	}
	descriptor, err := contract.DecodeGenesisDescriptorCore(facts.Descriptor)
	if err != nil {
		t.Fatal(err)
	}
	composition, err := newLocalProviderComposition(directory, facts.Domain)
	if err != nil {
		t.Fatal(err)
	}
	presentID := func(id contract.ID) contract.PublicField[contract.ID] {
		return contract.PublicField[contract.ID]{State: contract.PublicPresent, Value: id}
	}
	presentText := func(text string) contract.PublicField[string] {
		return contract.PublicField[string]{State: contract.PublicPresent, Value: text}
	}
	presentBytes := func(body []byte) contract.PublicField[[]byte] {
		return contract.PublicField[[]byte]{State: contract.PublicPresent, Value: body}
	}
	signing := descriptor.NormalSigning
	input := contract.PublicConfiguration{
		Store:     contract.PublicStoreSettings{DomainID: presentID(facts.Domain), Provider: contract.PublicField[contract.Family]{State: contract.PublicPresent, Value: localProviderCode}, ConstructionProfile: contract.PublicField[uint16]{State: contract.PublicPresent, Value: contract.StoreConstructionProfile}, Location: presentBytes([]byte(composition.location())), Owner: presentBytes([]byte("local-owner!")), Display: presentBytes([]byte(`{"rack_label":"local-rack-17"}`))},
		Authority: contract.PublicAuthoritySettings{RecipientID: presentID(descriptor.AuthorityRecipientID), Signing: contract.PublicSigningSettings{Provider: contract.PublicField[contract.Family]{State: contract.PublicPresent, Value: localProviderCode}, Selector: presentText(signing.KeySelector), PublicKey: presentBytes(signing.SPKI), Fingerprint: presentID(signing.Fingerprint), Role: contract.PublicField[uint8]{State: contract.PublicPresent, Value: contract.NormalSigningRole}, Profile: contract.PublicField[uint16]{State: contract.PublicPresent, Value: contract.P256SigningProfile}}},
		Recovery:  contract.PublicRecoverySettings{Enabled: contract.PublicField[bool]{State: contract.PublicPresent}},
		Entries:   contract.PublicField[[]contract.PublicEntry]{State: contract.PublicPresent}, Recipients: contract.PublicField[[]contract.PublicRecipient]{State: contract.PublicPresent}, OutputBindings: contract.PublicField[[]contract.PublicOutputBinding]{State: contract.PublicPresent}, Routing: contract.PublicField[[]contract.PublicRoutingRule]{State: contract.PublicPresent},
	}
	for _, row := range descriptor.Recipients {
		b := row.CurrentBinding
		input.Recipients.Value = append(input.Recipients.Value, contract.PublicRecipient{RecipientID: row.RecipientID, DisplayName: presentText(row.DisplayName), Encryption: contract.PublicEncryptionSettings{Provider: contract.PublicField[contract.Family]{State: contract.PublicPresent, Value: localProviderCode}, Selector: presentText(b.KeySelector), PublicKey: presentBytes(b.SPKI), Fingerprint: presentID(b.Fingerprint), WrapProfile: contract.PublicField[uint16]{State: contract.PublicPresent, Value: b.WrapProfile}, ProtectionClass: contract.PublicField[uint8]{State: contract.PublicPresent, Value: b.ProtectionClass}}})
	}
	validator := core.NewPublicConfigurationValidator(func(code contract.Family) (contract.ProviderContracts, contract.ProviderChecks) {
		if code == localProviderCode {
			return composition.contracts, composition.checks
		}
		return contract.ProviderContracts{}, contract.ProviderChecks{}
	}, nil)
	got := validator.Validate(ctx, input)
	if !got.Valid || !got.Complete || len(got.Diagnostics) != 0 || string(got.Configuration.Store.Display.Value) != `{"rack_label":"local-rack-17"}` {
		t.Fatal("third-provider display required a cloud-specific field", got.Diagnostics)
	}
	input.Store.Display.Value[0] = '!'
	if string(got.Configuration.Store.Display.Value) != `{"rack_label":"local-rack-17"}` {
		t.Fatal("display capture borrows caller bytes")
	}
	for _, text := range []string{`{"rack_label":"different"}`, `{"credential":"private"}`, `{"rack_label":"local-rack-17","rack_label":"local-rack-17"}`} {
		input.Store.Display = presentBytes([]byte(text))
		got = validator.Validate(ctx, input)
		if got.Valid || got.Complete {
			t.Fatal("unqualified public display accepted")
		}
	}
	fields, valid := composition.checks.PublicStoreFields(composition.configuration())
	if !valid {
		t.Fatal("selected author fields refused")
	}
	encoded, valid := contract.EncodeStoreDisplayFields(fields)
	if !valid || string(encoded) != `{"rack_label":"local-rack-17","owner_label":"public operator"}` {
		t.Fatal("independent fifth public label or complete projection lost")
	}
}
