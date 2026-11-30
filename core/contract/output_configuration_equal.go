package contract

import "slices"

// SameDeclaration compares complete canonical output facts across supported
// storage schemas. Callers validate each configuration at its source boundary.
func (v OutputConfiguration) SameDeclaration(other OutputConfiguration) bool {
	return v.DomainID == other.DomainID &&
		slices.EqualFunc(v.Bindings, other.Bindings, outputBindingDeclarationEqual) &&
		slices.Equal(v.DefaultDestinations, other.DefaultDestinations) &&
		slices.EqualFunc(v.Routes, other.Routes, func(a, b OutputRoute) bool {
			return a.EntryIncarnationID == b.EntryIncarnationID && slices.Equal(a.Destinations, b.Destinations)
		}) && slices.EqualFunc(v.Groups, other.Groups, slices.Equal[[]ID])
}
