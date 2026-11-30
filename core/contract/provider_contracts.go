package contract

import "unicode/utf8"

type ProviderContractKind uint8

const (
	StoreContract ProviderContractKind = iota + 1
	TrustContract
	KMSContract
)

// ProviderContractID identifies the semantics qualified by a provider author.
// Build provenance has its own release records and is independent of this ID.
func ProviderContractID(kind ProviderContractKind, namespace string, revision uint32) (ID, error) {
	if kind < StoreContract || kind > KMSContract || len(namespace) == 0 || len(namespace) > 256 || !utf8.ValidString(namespace) || revision == 0 {
		return ID{}, ErrRecord
	}
	w := cryptoWriter{b: []byte("ENKV/PROVIDER-CONTRACT/v1\x00")}
	w.u8(uint8(kind))
	w.blob([]byte(namespace))
	w.u32(revision)
	return Hash(w.b), nil
}

// ProviderContracts is a value supplied by one trusted compiled composition.
type ProviderContracts struct {
	Code              Family
	Store, Trust, KMS ID
}

func (p ProviderContracts) Valid() bool {
	return p.Code != 0 && publicIDsValid(p.Store, p.Trust, p.KMS) && p.Store != p.Trust && p.Store != p.KMS && p.Trust != p.KMS
}

func (p ProviderContracts) CryptoSupportID() ID {
	if !p.Valid() {
		return ID{}
	}
	w := cryptoWriter{b: []byte("ENKV/CRYPTO-SUPPORT/v3\x00")}
	w.blob([]byte(CryptoProfile))
	w.id(p.KMS)
	w.blob([]byte(CryptoVersion))
	return Hash(w.b)
}

func (p ProviderContracts) TrustInterpretationID() ID {
	if !p.Valid() {
		return ID{}
	}
	w := cryptoWriter{b: []byte("ENKV/TRUST-INTERPRETATION/v10\x00")}
	w.id(p.Trust)
	w.blob([]byte("p256-ecdsa-sha256-asn1"))
	for _, role := range []uint8{NormalSigningRole, RecoverySigningRole} {
		var purposes []byte
		for i := 0; i < 256; i++ {
			if SigningPurposeAllowed(role, Purpose(i)) {
				purposes = append(purposes, byte(i))
			}
		}
		w.u8(uint8(len(purposes)))
		w.raw(purposes)
	}
	return Hash(w.b)
}

func (p ProviderContracts) InterpretationID() ID {
	if !p.Valid() {
		return ID{}
	}
	w := cryptoWriter{b: []byte("ENKV/INTERPRETATION/v2\x00")}
	w.blob([]byte(FormatVersion))
	w.blob([]byte(EngineVersion))
	w.blob([]byte(ComponentContractVersion))
	w.id(p.Store)
	w.id(p.TrustInterpretationID())
	w.id(p.CryptoSupportID())
	return Hash(w.b)
}

func (p ProviderContracts) CellID(store, trust ID) (ID, error) {
	if !p.Valid() || !publicIDsValid(store, trust) {
		return ID{}, ErrRecord
	}
	w := cryptoWriter{b: []byte("ENKV/CELL/v2\x00")}
	w.id(p.InterpretationID())
	w.id(store)
	w.id(trust)
	return Hash(w.b), nil
}

// ProviderChecks holds the selected built-in's local verifiers. The pointer
// keeps a descriptor comparable and the callbacks cannot be replaced after construction.
type ProviderChecks struct{ entry *providerChecks }

type providerChecks struct {
	contracts ProviderContracts
	kms       KMSIdentityDecoder
	token     func(string) bool
	store     StoreCodec
	selector  func(string, bool) bool
}

func NewProviderChecks(contracts ProviderContracts, kms KMSIdentityDecoder, token func(string) bool, store StoreCodec, selector func(string, bool) bool) (ProviderChecks, error) {
	if !contracts.Valid() || kms == nil || token == nil || !store.Valid() || selector == nil {
		return ProviderChecks{}, ErrRecord
	}
	return ProviderChecks{&providerChecks{contracts: contracts, kms: kms, token: token, store: store, selector: selector}}, nil
}

func (c ProviderChecks) Valid() bool { return c.entry != nil && c.entry.contracts.Valid() }

// Matches binds every verifier to the independently selected semantic tuple.
func (c ProviderChecks) Matches(contracts ProviderContracts) bool {
	return c.Valid() && c.entry.contracts == contracts
}

func (c ProviderChecks) AcceptsKeySelector(selector string, signing bool) bool {
	return c.Valid() && keySelectorError(selector) == nil && c.entry.selector(selector, signing)
}

func (c ProviderChecks) IndependentPublicKeys(a, b KMSBinding, selected ID) bool {
	return c.Valid() && selected == c.entry.contracts.KMS && a.Provider == c.entry.contracts.Code && b.Provider == c.entry.contracts.Code && IndependentPublicKMSBindings(a, b, selected, c.entry.kms)
}

func (d Descriptor) AcceptsToken(t Token) bool {
	return d.Checks.Matches(d.Contracts) && d.Contracts.Code == d.Family && d.Checks.AcceptsToken(d.Family, t)
}

func (c ProviderChecks) AcceptsToken(family Family, t Token) bool {
	return c.Valid() && family == c.entry.contracts.Code && family == t.Family && t.Valid() && c.entry.token(t.Value)
}

// CheckRead rejects a successful response that cannot name its exact Store version.
func (d Descriptor) CheckRead(r ReadResult) ReadResult {
	if r.Status == ReadOK && (r.Reason != ReasonNone || !d.AcceptsToken(r.Token)) {
		return ReadResult{Status: ReadInvalid, Reason: ReasonMalformed}
	}
	return r
}
func (d Descriptor) AcceptsControl(c ControlCore) bool {
	if !d.Checks.Matches(d.Contracts) || d.Contracts.Code != d.Family || c.Provider != d.Family {
		return false
	}
	if c.NormalSigning.Provider != d.Family || c.AuthorityKMSBinding.Provider != d.Family ||
		!d.Checks.AcceptsKeySelector(c.NormalSigning.KeySelector, true) ||
		!d.Checks.AcceptsKeySelector(c.AuthorityKMSBinding.KeySelector, false) {
		return false
	}
	if c.Recovery == nil {
		return true
	}
	return c.Recovery.Signing.Provider == d.Family && c.Recovery.KMS.Provider == d.Family &&
		d.Checks.AcceptsKeySelector(c.Recovery.Signing.KeySelector, true) && d.Checks.AcceptsKeySelector(c.Recovery.KMS.KeySelector, false) &&
		IndependentQualifiedKMSBindings(c.AuthorityKMSBinding, c.Recovery.KMS, d.Contracts.KMS, d.Checks.entry.kms)
}

// MatchStoreConfiguration checks canonical syntax and the independent candidate
// relation under the selected provider contract, including its owner guard.
func (c ProviderChecks) MatchStoreConfiguration(location StoreLocation, selected StoreConfiguration) bool {
	if !c.Matches(location.Contracts) || selected.Provider != c.entry.contracts.Code || selected.ConstructionProfile != StoreConstructionProfile || selected.StoreContractID != c.entry.contracts.Store || !StoreConfigurationValid(selected) || !StoreLocationValid(location) {
		return false
	}
	return c.entry.store.ValidateLocation(location) && c.entry.store.MatchConfiguration(location, selected)
}

// DecodeStoreConfiguration returns the selected provider's public projections.
func (c ProviderChecks) DecodeStoreConfiguration(selected StoreConfiguration) (StoreLocation, bool) {
	if !c.Valid() || !StoreConfigurationValid(selected) || selected.Provider != c.entry.contracts.Code || selected.ConstructionProfile != StoreConstructionProfile || selected.StoreContractID != c.entry.contracts.Store {
		return StoreLocation{}, false
	}
	location, ok := c.entry.store.DecodeConfiguration(selected)
	if !ok || location.Provider != c.entry.contracts.Code || location.Contracts != (ProviderContracts{}) && location.Contracts != c.entry.contracts || location.Checks.Valid() && !location.Checks.Matches(c.entry.contracts) {
		return StoreLocation{}, false
	}
	location.Contracts, location.Checks = c.entry.contracts, c
	return location, StoreLocationValid(location)
}

func (c ProviderChecks) IndependentKeys(a, b KMSBinding, selected ID) bool {
	return c.Valid() && selected == c.entry.contracts.KMS && a.Provider == c.entry.contracts.Code && b.Provider == c.entry.contracts.Code && IndependentQualifiedKMSBindings(a, b, selected, c.entry.kms)
}

// AcceptsStoreConfiguration checks the selected codec, semantic contract and
// exact helper identity before any common caller uses its location projections.
func (d Descriptor) AcceptsStoreConfiguration(configuration StoreConfiguration) bool {
	if !d.Valid() || configuration.Provider != d.Family || configuration.ConstructionProfile != StoreConstructionProfile || configuration.StoreContractID != d.Contracts.Store {
		return false
	}
	identity, err := StoreConfigurationID(configuration)
	if err != nil || identity != d.Identity {
		return false
	}
	location, ok := d.Checks.DecodeStoreConfiguration(configuration)
	return ok && location.Provider == d.Family && location.PrefixBeforeHEAD == d.Prefix && d.HeadKey == location.PrefixBeforeHEAD+"/HEAD"
}
