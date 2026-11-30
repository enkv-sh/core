package contract

import "bytes"

// PublicationDeletionTargetDigest binds the immutable public resource facts
// required after its configuration binding has been removed.
func PublicationDeletionTargetDigest(coordinate PublicationCoordinate) (ID, error) {
	c := coordinate
	if c.DomainID.IsZero() || c.CoordinateID.IsZero() || c.LastBindingIncarnationID.IsZero() || c.LastEntryIncarnationID.IsZero() || c.DeletionTargetRowDigest.IsZero() || !outputIdentifierValid(c.ServiceContractID) || !outputCoordinateValid(c.CanonicalTarget) || !outputIdentifierValid(c.DeletionTargetContractID) || !outputIdentifierValid(c.DeletionConfigContractID) || !outputIdentifierValid(c.DeletionCredentialRouteContractID) || len(c.DeletionTargetData) > MaxOutputTargetDataBytes || !publicationSafeID(c.DeletionConsumerLocator) || !c.LocatorRequiresCreation && c.DeletionConsumerLocator == "" || c.DeletionPayloadEncoding != OutputEncodingRaw && c.DeletionPayloadEncoding != OutputEncodingBase64 {
		return ID{}, ErrRecord
	}
	locator := c.DeletionConsumerLocator
	if c.LocatorRequiresCreation {
		locator = ""
	}
	w := cryptoHashWriter("ENKV/PUBLICATION/DELETE-TARGET/v1\x00")
	for _, id := range []ID{c.DomainID, c.CoordinateID, c.LastBindingIncarnationID, c.LastEntryIncarnationID} {
		w.id(id)
	}
	for _, text := range []string{c.ServiceContractID, c.CanonicalTarget, c.DeletionTargetContractID, c.DeletionConfigContractID, string(c.DeletionTargetData), locator} {
		w.blob([]byte(text))
	}
	w.u8(c.DeletionPayloadEncoding)
	w.blob([]byte(c.DeletionCredentialRouteContractID))
	return w.result(0).Digest, nil
}

// PublicationTargetContinuityDigest identifies the checked inputs of a signed
// apply's resource-continuity attestation. Its hash grants no authority itself.
func PublicationTargetContinuityDigest(coordinate PublicationCoordinate, target OutputTarget, originalAttemptID ID) (ID, error) {
	c := coordinate
	deletion, err := PublicationDeletionTargetDigest(c)
	if err != nil || originalAttemptID.IsZero() || !c.DeletionTargetDigest.IsZero() && c.DeletionTargetDigest != deletion || !outputTargetCoreValid(target) || target.ServiceContractID != c.ServiceContractID || target.CanonicalTarget != c.CanonicalTarget || target.EntryIncarnationID != c.LastEntryIncarnationID || target.LocatorRequiresCreation != c.LocatorRequiresCreation {
		return ID{}, ErrRecord
	}
	w := cryptoHashWriter("ENKV/PUBLICATION/TARGET-CONTINUITY/v1\x00")
	for _, id := range []ID{c.DomainID, c.CoordinateID, c.LastBindingIncarnationID, c.LastEntryIncarnationID, originalAttemptID, c.DeletionTargetRowDigest, deletion} {
		w.id(id)
	}
	for _, text := range []string{target.TargetContractID, string(target.TargetData), target.ConsumerLocator} {
		w.blob([]byte(text))
	}
	return w.result(0).Digest, nil
}

// PublicationTargetContinuityValid checks the exact selected attestation input.
// Its caller separately authenticates the selected coordinate and original birth.
func PublicationTargetContinuityValid(coordinate PublicationCoordinate, target OutputTarget, originalAttemptID ID) bool {
	digest, err := PublicationTargetContinuityDigest(coordinate, target, originalAttemptID)
	return err == nil && !coordinate.ActiveContinuityDigest.IsZero() && digest == coordinate.ActiveContinuityDigest
}

// PublicationOriginalTargetMatches compares resource facts independently of
// write settings, consumer parameters and current action capabilities.
func PublicationOriginalTargetMatches(coordinate PublicationCoordinate, target OutputTarget) bool {
	locator := coordinate.DeletionConsumerLocator
	if coordinate.LocatorRequiresCreation {
		locator = ""
	}
	return coordinate.ServiceContractID == target.ServiceContractID && coordinate.CanonicalTarget == target.CanonicalTarget && coordinate.LastEntryIncarnationID == target.EntryIncarnationID && coordinate.DeletionTargetContractID == target.TargetContractID && bytes.Equal(coordinate.DeletionTargetData, target.TargetData) && coordinate.LocatorRequiresCreation == target.LocatorRequiresCreation && locator == target.ConsumerLocator
}

// PublicationRetainedCreationMatches validates the immutable creation relation
// under the marker's own schema. Current markers bind deletion facts directly.
func PublicationRetainedCreationMatches(coordinate PublicationCoordinate, marker PublicationMarker) bool {
	if marker.DomainID != coordinate.DomainID || marker.CoordinateID != coordinate.CoordinateID || marker.Projection.BindingIncarnationID != coordinate.LastBindingIncarnationID || marker.Projection.EntryIncarnationID != coordinate.LastEntryIncarnationID || marker.BirthServiceContractID != coordinate.ServiceContractID || marker.Projection.Action != PublicationCreateEmpty && marker.Projection.Action != PublicationCreateWithValue {
		return false
	}
	if marker.Schema == 5 {
		return marker.Projection.TargetRowDigest == coordinate.DeletionTargetRowDigest && marker.BirthTargetContractID == coordinate.DeletionTargetContractID && marker.DeletionTargetDigest.IsZero()
	}
	digest, err := PublicationDeletionTargetDigest(coordinate)
	return marker.Schema == PublicationMarkerSchema && err == nil && !coordinate.DeletionTargetDigest.IsZero() && coordinate.DeletionTargetDigest == digest && marker.DeletionTargetDigest == digest
}

// PublicationContinuityOriginalMatches checks the exact retained creation that
// anchors a signed apply attestation. The current owned birth is separate.
func PublicationContinuityOriginalMatches(c PublicationCoordinate, target OutputTarget, destination string, original PublicationMarker) bool {
	return destination == c.DeletionDestinationID && c.BindingState == PublicationBindingActive && c.ActiveBindingIncarnationID == c.LastBindingIncarnationID && PublicationRetainedCreationMatches(c, original) && PublicationTargetContinuityValid(c, target, original.AttemptID)
}
