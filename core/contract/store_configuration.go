package contract

import "bytes"

const (
	StoreConstructionProfile           uint16 = 3
	MaxStoreConfigurationLength               = 4 << 10
	storeConfigurationPrefix                  = "ENKV/STORE-CONFIGURATION/v2\x00"
	MaxStoreConfigurationVariableBytes        = MaxStoreConfigurationLength - len(storeConfigurationPrefix) - 1 - 32 - 32 - 8
)

// StoreConfiguration binds canonical provider-owned location and owner bytes.
// Profile 2 retains the released v1 record. Region, Bucket, PrefixBeforeHEAD and
// ExpectedOwner are checked adapter projections; they do not encode v2 syntax.
type StoreConfiguration struct {
	Provider                                        Family
	ConstructionProfile                             uint16
	StoreContractID, DomainID                       ID
	Location, Owner                                 string
	Region, Bucket, PrefixBeforeHEAD, ExpectedOwner string
}

// StoreLocation is independent candidate input. Its codec comes from the same
// qualified source that performs its reads, never from the selected helper.
type StoreLocation struct {
	Contracts                                       ProviderContracts
	Checks                                          ProviderChecks
	OwnerGuardRequired                              bool
	Provider                                        Family
	Location, Owner                                 string
	Region, Bucket, PrefixBeforeHEAD, ExpectedOwner string
}

// StoreCodec supplies the selected provider's local canonical interpretation.
// Each callback is pure and bounded, with no credentials or provider requests.
type StoreCodec struct {
	PublicFields        func(StoreConfiguration) ([][2]string, bool)
	ValidateLocation    func(StoreLocation) bool
	MatchConfiguration  func(StoreLocation, StoreConfiguration) bool
	DecodeConfiguration func(StoreConfiguration) (StoreLocation, bool)
}

func (c StoreCodec) Valid() bool {
	return c.ValidateLocation != nil && c.MatchConfiguration != nil && c.DecodeConfiguration != nil
}

func StoreLocationValid(v StoreLocation) bool {
	return v.Contracts.Code == v.Provider && v.Checks.Matches(v.Contracts) && v.Checks.entry.store.ValidateLocation(v)
}

func StoreConfigurationValid(v StoreConfiguration) bool {
	if v.ConstructionProfile == legacyStoreConstructionProfile {
		return v.StoreContractID.IsZero() && v.Location == "" && v.Owner == "" && legacyStoreConfigurationValid(v)
	}
	return v.ConstructionProfile == StoreConstructionProfile && v.Provider != 0 && !v.StoreContractID.IsZero() && !v.DomainID.IsZero() && len(v.Location) > 0 && len(v.Location) <= MaxStoreConfigurationLength && len(v.Owner) <= MaxStoreConfigurationLength && len(storeConfigurationPrefix)+1+32+32+8+len(v.Location)+len(v.Owner) <= MaxStoreConfigurationLength
}

func EncodeStoreConfiguration(v StoreConfiguration) ([]byte, error) {
	if v.ConstructionProfile == legacyStoreConstructionProfile {
		return encodeLegacyStoreConfiguration(v)
	}
	if !StoreConfigurationValid(v) {
		return nil, ErrRecord
	}
	w := cryptoWriter{b: make([]byte, 0, 128+len(v.Location)+len(v.Owner))}
	w.raw([]byte(storeConfigurationPrefix))
	w.u8(uint8(v.Provider))
	w.id(v.StoreContractID)
	w.id(v.DomainID)
	w.blob([]byte(v.Location))
	w.blob([]byte(v.Owner))
	return w.b, nil
}

func DecodeStoreConfiguration(body []byte) (StoreConfiguration, error) {
	if len(body) > MaxStoreConfigurationLength {
		return StoreConfiguration{}, ErrRecordCapacity
	}
	if bytes.HasPrefix(body, []byte(legacyStoreConfigurationPrefix)) {
		return decodeLegacyStoreConfiguration(body)
	}
	r := newRecordReader(body)
	if !bytes.Equal(r.take(len(storeConfigurationPrefix)), []byte(storeConfigurationPrefix)) {
		return StoreConfiguration{}, ErrRecord
	}
	v := StoreConfiguration{ConstructionProfile: StoreConstructionProfile, Provider: Family(r.u8()), StoreContractID: r.id(), DomainID: r.id()}
	v.Location = string(r.blob(MaxStoreConfigurationLength))
	v.Owner = string(r.blob(MaxStoreConfigurationLength))
	if r.end() != nil || !StoreConfigurationValid(v) {
		return StoreConfiguration{}, ErrRecord
	}
	return v, nil
}

func StoreConfigurationID(v StoreConfiguration) (ID, error) {
	body, err := EncodeStoreConfiguration(v)
	if err != nil {
		return ID{}, err
	}
	return Hash(body), nil
}
func (c ProviderChecks) StoreConfigurationKey(v StoreConfiguration) (string, error) {
	location, ok := c.DecodeStoreConfiguration(v)
	if !ok {
		return "", ErrRecord
	}
	id, err := StoreConfigurationID(v)
	if err != nil {
		return "", err
	}
	return StoreConfigurationKeyForID(v.Provider, location.PrefixBeforeHEAD, v.DomainID, id)
}
func StoreConfigurationKeyForID(provider Family, prefix string, domain, storeID ID) (string, error) {
	if provider == 0 || len(prefix) == 0 || len(prefix) > MaxStorePrefixLength || domain.IsZero() || storeID.IsZero() {
		return "", ErrRecord
	}
	return StoreObjectKey(prefix, domain, StoreObjectIdentity{Namespace: StoreConfigurationObject, ObjectID: storeID})
}
