package configuration

import (
	"enkv.sh/core/contract"
	"enkv.sh/core/format"
)

// StoreConfigurationForModel checks the source's selected helper against the
// current provider contract and exact recorded identity.
func StoreConfigurationForModel(m *Model) (contract.StoreConfiguration, error) {
	if m == nil {
		return contract.StoreConfiguration{}, ErrSourceInvalid
	}
	current, err := CanonicalStoreConfiguration(m.Provider, m.DomainID, m.Store)
	if err != nil {
		return contract.StoreConfiguration{}, err
	}
	var expected contract.ID
	if len(m.Basis.Descriptor) != 0 {
		d, e := contract.DecodeGenesisDescriptorCore(m.Basis.Descriptor)
		if e != nil {
			return contract.StoreConfiguration{}, e
		}
		expected = d.StoreID
	} else if len(m.Basis.HEAD) != 0 {
		h, e := format.DecodeHead(m.Basis.HEAD)
		if e != nil {
			return contract.StoreConfiguration{}, e
		}
		expected = h.Core.Store
	} else if len(m.Basis.Control) != 0 {
		c, e := contract.DecodeControlCore(m.Basis.Control)
		if e != nil {
			return contract.StoreConfiguration{}, e
		}
		expected = c.StoreID
	}
	body := m.Basis.StoreConfiguration
	if m.Observation != nil && len(m.Observation.StoreConfiguration) != 0 {
		body = m.Observation.StoreConfiguration
	}
	if len(body) != 0 {
		selected, e := contract.DecodeStoreConfiguration(body)
		if e != nil {
			return contract.StoreConfiguration{}, e
		}
		id, e := contract.StoreConfigurationID(selected)
		location, ok := DecodeStoreLocation(selected)
		if e != nil || selected.ConstructionProfile != contract.StoreConstructionProfile || selected.DomainID != m.DomainID || !expected.IsZero() && id != expected || !ok || location.Location != current.Location || location.Owner != current.Owner {
			return contract.StoreConfiguration{}, ErrSourceInvalid
		}
		selected.Region, selected.Bucket, selected.PrefixBeforeHEAD, selected.ExpectedOwner = location.Region, location.Bucket, location.PrefixBeforeHEAD, location.ExpectedOwner
		return selected, nil
	}
	return StoreConfigurationForIdentity(m.Provider, m.DomainID, m.Store, expected)
}

// StoreConfigurationForIdentity selects a helper only when its exact canonical
// identity equals a retained candidate or basis identity. A zero identity names
// a fresh current helper. This supplies no authentication for the caller.
func StoreConfigurationForIdentity(provider contract.Family, domain contract.ID, location contract.StoreLocation, expected contract.ID) (contract.StoreConfiguration, error) {
	current, err := CanonicalStoreConfiguration(provider, domain, location)
	if err != nil {
		return contract.StoreConfiguration{}, err
	}
	if expected.IsZero() {
		return current, nil
	}
	id, err := contract.StoreConfigurationID(current)
	if err == nil && id == expected {
		return current, nil
	}
	return contract.StoreConfiguration{}, ErrSourceInvalid
}

func storeConfigurationFromOpaque(provider contract.Family, domain contract.ID, l contract.StoreLocation, semantic contract.ID) (contract.StoreConfiguration, error) {
	if l.Provider != 0 && l.Provider != provider {
		return contract.StoreConfiguration{}, ErrSourceInvalid
	}
	c := contract.StoreConfiguration{Provider: provider, ConstructionProfile: contract.StoreConstructionProfile, StoreContractID: semantic, DomainID: domain, Location: l.Location, Owner: l.Owner, Region: l.Region, Bucket: l.Bucket, PrefixBeforeHEAD: l.PrefixBeforeHEAD, ExpectedOwner: l.ExpectedOwner}
	decoded, valid := DecodeStoreLocation(c)
	if !valid {
		return contract.StoreConfiguration{}, ErrSourceInvalid
	}
	c.Region, c.Bucket, c.PrefixBeforeHEAD, c.ExpectedOwner = decoded.Region, decoded.Bucket, decoded.PrefixBeforeHEAD, decoded.ExpectedOwner
	return c, nil
}

// StoreLocationForModel supplies only selected codec facts. Optional source
// projections cannot replace or override the canonical location and owner.
func StoreLocationForModel(m *Model) (contract.StoreLocation, error) {
	c, err := StoreConfigurationForModel(m)
	if err != nil {
		return contract.StoreLocation{}, err
	}
	location, valid := DecodeStoreLocation(c)
	if !valid {
		return contract.StoreLocation{}, ErrSourceInvalid
	}
	return location, nil
}
