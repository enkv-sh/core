package contract

// ReadProfile binds current crypto meanings to the exact compiled provider.
// Its fields cannot be populated from wire input.
type ReadProfile struct{ target ProviderContracts }

func (d Descriptor) ReadProfile(c CurrentControl) (ReadProfile, bool) {
	if c.Provider != d.Family || d.Contracts.Code != d.Family || !d.Checks.Matches(d.Contracts) ||
		c.CompatibilityID != CompatibilityID() || c.CryptoSupportID != d.Contracts.CryptoSupportID() ||
		c.TrustInterpretationID != d.Contracts.TrustInterpretationID() || c.NormalSigning.Binding.Interpretation != d.Contracts.InterpretationID() {
		return ReadProfile{}, false
	}
	return ReadProfile{target: d.Contracts}, true
}

func (d Descriptor) ReadableState(c CurrentControl) bool { _, ok := d.ReadProfile(c); return ok }

// CryptoIDs accepts only the selected current provider. An empty profile uses
// that provider's current meanings for callers without a selected read profile.
func (p ReadProfile) CryptoIDs(target ProviderContracts) (compatibility, support ID, ok bool) {
	if !target.Valid() || p != (ReadProfile{}) && p.target != target {
		return ID{}, ID{}, false
	}
	return CompatibilityID(), target.CryptoSupportID(), true
}
