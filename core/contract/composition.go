package contract

import (
	"crypto/ecdsa"

	"enkv.sh/sdk/artifact/credentialroute"
)

const CoreVersion = "v0.1.3"
const EngineVersion = "state-session/v10"
const FormatVersion = "canonical-state/v18"
const ComponentContractVersion = "store-trust-crypto/v10"
const CryptoVersion = "supplied-secret/v4"
const CryptoProfile = "rsa3072-oaep-sha256-aes256gcm-hmacsha256/v2"

func CompatibilityID() ID {
	w := cryptoWriter{b: []byte("ENKV/COMPATIBILITY/v9\x00")}
	w.blob([]byte(FormatVersion))
	w.blob([]byte(CryptoProfile))
	return Hash(w.b)
}

type ComponentKind uint8

const (
	StoreComponentKind     ComponentKind = 1
	TrustComponentKind     ComponentKind = 2
	GeneratorComponentKind ComponentKind = 3
)

// These are the three closed registry row types. Compositions own static rows;
// no runtime registration or discovery entry point exists.
type ComponentImplementation struct {
	Family                 Family
	Kind                   ComponentKind
	Class, Module, Version string
}
type VerifierParser struct {
	Family Family
	Class  string
	Parse  func([]byte) (*ecdsa.PublicKey, error)
}
type ConstructionClass struct {
	Family Family
	Kind   ComponentKind
	Class  string
}

// GeneratorImplementation identifies one exact admitted artifact and public route.
type GeneratorImplementation struct {
	Schema                                                                    uint16
	Kind                                                                      ComponentKind
	DescriptorID, ProtocolID, ExecutorID, ArtifactContractID                  ID
	DependencyManifestID, ArtifactSHA256, ConfigContractID, CredentialRouteID ID
	CredentialRoute                                                           []byte
	ArtifactLength                                                            uint64
	Module, Command, Version, GoVersion, NativeTuple                          string
}

func (v GeneratorImplementation) ArtifactBound() bool {
	return !v.ArtifactSHA256.IsZero() && v.ArtifactLength > 0
}
func (v GeneratorImplementation) ValidateArtifact() error {
	if v.Schema != GeneratorImplementationSchema || v.Kind != GeneratorComponentKind || !v.ArtifactBound() || !publicIDsValid(v.DescriptorID, v.ProtocolID, v.ExecutorID, v.ArtifactContractID, v.DependencyManifestID, v.ConfigContractID) {
		return ErrRecord
	}
	for _, s := range []string{v.Module, v.Command, v.Version, v.GoVersion, v.NativeTuple} {
		if s == "" || len(s) > 1024 {
			return ErrRecordCapacity
		}
	}
	if v.NativeTuple != "darwin/arm64" && v.NativeTuple != "linux/amd64" {
		return ErrRecord
	}
	return nil
}
func (v GeneratorImplementation) Validate() error {
	if err := v.ValidateArtifact(); err != nil {
		return err
	}
	route, err := credentialroute.Decode(v.CredentialRoute)
	if err != nil {
		return ErrRecord
	}
	id, err := credentialroute.Identity(route)
	if err != nil || ID(id) != v.CredentialRouteID {
		return ErrRecord
	}
	return nil
}

type CompatibilityManifest struct {
	Contracts                               ProviderContracts
	Identity                                ID
	Core, Engine, Format, ComponentContract string
	Crypto, CryptoProfile                   string
	Components                              []ComponentImplementation
	Generators                              []GeneratorImplementation
	Verifiers                               []VerifierParser
	Constructions                           []ConstructionClass
}

// Cell holds one exact provider pair and its private Crypto runtime. It cannot
// supply Core, source, operation or consumer admission.
type Cell struct {
	Store    Store
	Trust    Trust
	Crypto   Crypto
	Identity ID
}

// NewCell verifies the three independently constructed routes before the
// composition can expose them as a single installed state cell.
func NewCell(expected ProviderContracts, store Store, trust Trust, crypto Crypto) (Cell, error) {
	if !expected.Valid() || store == nil || trust == nil || crypto == nil {
		return Cell{}, ErrRecord
	}
	d := store.Descriptor()
	signing, ok := trust.(ScopedTrust)
	if !d.Valid() || d.Contracts != expected || !ok || trust.Family() != expected.Code || signing.UsageProfile().ContractID != expected.Trust {
		return Cell{}, ErrRecord
	}
	private, ok := crypto.(interface{ ProviderContracts() ProviderContracts })
	if !ok || private.ProviderContracts() != expected || crypto.InstanceID().IsZero() {
		return Cell{}, ErrRecord
	}
	id, err := expected.CellID(d.Identity, trust.Identity())
	if err != nil {
		return Cell{}, err
	}
	return Cell{Store: store, Trust: trust, Crypto: crypto, Identity: id}, nil
}
