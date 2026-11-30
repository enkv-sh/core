package core

import (
	"context"
	"slices"

	"enkv.sh/core/contract"
	protocol "enkv.sh/sdk/protocols/output"
)

// PublicOutputContinuityQualifier checks one exact public resource relation
// through the implementation selected by the trusted composition.
type PublicOutputContinuityQualifier func(context.Context, string, string, protocol.ResourceContinuityRequest) error

// WithOutputContinuity returns a validator with the same interpretation and a
// separate passive resource qualifier. It does not modify the original owner.
func (v *PublicConfigurationValidator) WithOutputContinuity(qualify PublicOutputContinuityQualifier) *PublicConfigurationValidator {
	if v == nil {
		return nil
	}
	out := *v
	out.continuity = qualify
	return &out
}

func publicationResourceRecord(target contract.OutputTarget) protocol.ResourceRecord {
	return protocol.ResourceRecord{TargetContractID: target.TargetContractID, CanonicalTarget: target.CanonicalTarget, ConsumerLocator: target.ConsumerLocator, TargetData: target.TargetData, PayloadEncoding: target.PayloadEncoding}
}

func (s *StateSession) qualifyOutputContinuity(ctx context.Context, comparison *Comparison, transition *contract.NormalOutputTransition) error {
	selected, err := selectedPublicationRelation(s.selectedImage())
	if err != nil {
		return err
	}
	for _, binding := range transition.Bindings {
		before := slices.IndexFunc(transition.Before.Bindings, func(old contract.OutputBinding) bool { return old.DestinationID == binding.DestinationID })
		if before < 0 {
			continue
		}
		bindingID := transition.Before.Bindings[before].IncarnationID
		for _, named := range binding.Targets {
			entry := slices.IndexFunc(transition.EntriesBefore, func(entry contract.MembershipRow) bool { return entry.Name == named.Name })
			if entry < 0 || slices.Contains(comparison.freshIncarnationSlots(), transition.EntriesBefore[entry].Slot) {
				continue
			}
			target := named.Target
			target.EntryIncarnationID = transition.EntriesBefore[entry].Incarnation
			coordinateID, err := contract.PublicationCoordinateID(s.root.Domain, target.ServiceContractID, target.CanonicalTarget)
			if err != nil {
				return err
			}
			coordinate, present := selected.coordinates[coordinateID]
			if !present || coordinate.DeletionTargetRowDigest.IsZero() {
				continue
			}
			if coordinate.LastBindingIncarnationID != bindingID || coordinate.LastEntryIncarnationID != target.EntryIncarnationID {
				continue
			}
			if contract.PublicationOriginalTargetMatches(coordinate, target) {
				continue
			}
			attempt, err := publicationContinuityOriginal(coordinate, target, binding.DestinationID, selected)
			if err != nil {
				attempt, err = publicationContinuityAttempt(coordinate, selected)
			}
			if err != nil {
				return err
			}
			digest, err := contract.PublicationTargetContinuityDigest(coordinate, target, attempt.AttemptID)
			if err != nil {
				return err
			}
			if !contract.PublicationTargetContinuityValid(coordinate, target, attempt.AttemptID) {
				if s.admission.outputContinuity == nil {
					return ErrPublicOutputUnavailable
				}
				deadline, ok := ctx.Deadline()
				if !ok || ctx.Err() != nil {
					return ErrPublicOutputUnavailable
				}
				deletion, err := contract.PublicationDeletionTargetDigest(coordinate)
				if err != nil {
					return err
				}
				request := protocol.ResourceContinuityRequest{Schema: 1, DeadlineUnixMillis: uint64(deadline.UnixMilli()), DomainID: protocol.ID(s.root.Domain), CoordinateID: protocol.ID(coordinateID), BindingIncarnationID: protocol.ID(bindingID), EntryIncarnationID: protocol.ID(target.EntryIncarnationID), OriginalAttemptID: protocol.ID(attempt.AttemptID), OriginalRowDigest: protocol.ID(coordinate.DeletionTargetRowDigest), DeletionDigest: protocol.ID(deletion), ServiceContractID: target.ServiceContractID, Original: publicationResourceRecord(publicationDeletionTarget(coordinate)), Current: publicationResourceRecord(target)}
				if err := s.admission.outputContinuity(ctx, binding.DestinationID, binding.Destination.ConfigContractID, request); err != nil {
					return err
				}
			}
			transition.Continuity = append(transition.Continuity, contract.OutputTargetContinuity{CoordinateID: coordinateID, Digest: digest})
		}
	}
	return nil
}

func publicationContinuityAttempt(coordinate contract.PublicationCoordinate, selected selectedPublication) (contract.PublicationMarker, error) {
	if coordinate.OwnerState == contract.PublicationOwnerQualified {
		birth, present := selected.markers[coordinate.OwnedBirthAttemptID]
		if !present || !publicationQualifiedBirthValid(coordinate.DomainID, coordinate, birth) {
			return contract.PublicationMarker{}, contract.ErrRecord
		}
		return birth, nil
	}
	if coordinate.OwnerState != contract.PublicationOwnerUncertainCreate {
		return contract.PublicationMarker{}, contract.ErrRecord
	}
	// Continuity checks an original create while its binding is still active.
	// Reserved-slot deletion keeps its separate retired-binding requirement.
	original := coordinate
	if original.BindingState == contract.PublicationBindingActive {
		if original.ActiveBindingIncarnationID != original.LastBindingIncarnationID {
			return contract.PublicationMarker{}, contract.ErrRecord
		}
		original.BindingState = contract.PublicationBindingRetired
		original.ActiveBindingIncarnationID = contract.ID{}
	}
	var found contract.PublicationMarker
	for _, marker := range selected.markers {
		if publicationReservedSlotEligible(original, marker) && (found.AttemptID.IsZero() || slices.Compare(marker.AttemptID[:], found.AttemptID[:]) < 0) {
			found = marker
		}
	}
	if found.AttemptID.IsZero() {
		return contract.PublicationMarker{}, contract.ErrRecord
	}
	return found, nil
}

func publicationCreationCoordinate(coordinate contract.PublicationCoordinate, plan publicationTargetPlan) (contract.PublicationCoordinate, error) {
	if coordinate.DeletionTargetRowDigest.IsZero() {
		if coordinate.OwnerState != contract.PublicationOwnerNone || coordinate.PossibleRemoteObject != 0 || coordinate.LateEffectRisk != 0 {
			return coordinate, contract.ErrRecord
		}
		coordinate.LastBindingIncarnationID = plan.binding
		coordinate.LastEntryIncarnationID = plan.target.EntryIncarnationID
		coordinate.DeletionTargetRowDigest = plan.targetDigest
		coordinate.DeletionDestinationID = plan.destination
		coordinate.DeletionConsumerLocator = plan.target.ConsumerLocator
		coordinate.DeletionTargetContractID = plan.target.TargetContractID
		coordinate.DeletionConfigContractID = plan.configContractID
		coordinate.DeletionTargetData = slices.Clone(plan.target.TargetData)
		coordinate.DeletionCredentialRouteContractID = plan.facts.CredentialRouteContractID
		coordinate.LocatorRequiresCreation = plan.target.LocatorRequiresCreation
		coordinate.DeletionPayloadEncoding = plan.target.PayloadEncoding
	} else if coordinate.LastBindingIncarnationID != plan.binding || coordinate.LastEntryIncarnationID != plan.target.EntryIncarnationID || coordinate.DeletionDestinationID != plan.destination || coordinate.DeletionConfigContractID != plan.configContractID || (!contract.PublicationOriginalTargetMatches(coordinate, plan.target) && !contract.PublicationTargetContinuityValid(coordinate, plan.target, plan.continuityOriginalAttempt)) {
		return coordinate, contract.ErrRecord
	}
	digest, err := contract.PublicationDeletionTargetDigest(coordinate)
	if err != nil || !coordinate.DeletionTargetDigest.IsZero() && coordinate.DeletionTargetDigest != digest {
		return coordinate, contract.ErrRecord
	}
	coordinate.Schema = contract.PublicationCoordinateSchema
	coordinate.DeletionTargetDigest = digest
	return coordinate, nil
}

func publicationContinuityOriginal(c contract.PublicationCoordinate, target contract.OutputTarget, destination string, selected selectedPublication) (contract.PublicationMarker, error) {
	var found contract.PublicationMarker
	if len(selected.markers) > contract.MaxPublicationMarkers {
		return found, contract.ErrRecordCapacity
	}
	for _, marker := range selected.markers {
		if contract.PublicationContinuityOriginalMatches(c, target, destination, marker) {
			if !found.AttemptID.IsZero() && found.AttemptID != marker.AttemptID {
				return contract.PublicationMarker{}, contract.ErrRecord
			}
			found = marker
		}
	}
	if found.AttemptID.IsZero() {
		return found, contract.ErrRecord
	}
	return found, nil
}

func bindPublicationContinuityImage(image *selectedImage, selected *selectedPublication) error {
	selected.continuity = make(map[contract.ID]contract.ID)
	needed := false
	for _, c := range selected.coordinates {
		needed = needed || !c.ActiveContinuityDigest.IsZero()
	}
	if !needed {
		return nil
	}
	if image.publicationProof != nil && image.publicationProof.matchesSelectedRows(image) {
		for coordinate, attempt := range image.publicationProof.continuity {
			if _, ok := selected.markers[attempt]; !ok {
				return contract.ErrRecord
			}
			selected.continuity[coordinate] = attempt
		}
		for id, c := range selected.coordinates {
			if !c.ActiveContinuityDigest.IsZero() && selected.continuity[id].IsZero() {
				return contract.ErrRecord
			}
		}
		return nil
	}
	if image.publicationContinuitySource != nil {
		origins, err := image.publicationContinuitySource.derive(image)
		if err != nil {
			return err
		}
		complete := true
		for id, c := range selected.coordinates {
			if !c.ActiveContinuityDigest.IsZero() {
				attempt := origins[id]
				if attempt.IsZero() {
					complete = false
					break
				}
				selected.continuity[id] = attempt
			}
		}
		if complete {
			return nil
		}
	}
	source, err := selectedOutputConfigurationBodySource(image)
	if err != nil {
		return err
	}
	visit := contract.OutputConfigurationVisit{TargetFields: func(binding contract.ID, destination string, target contract.OutputTarget) error {
		id, err := contract.PublicationCoordinateID(image.root.Domain, target.ServiceContractID, target.CanonicalTarget)
		if err != nil {
			return err
		}
		c := selected.coordinates[id]
		if c.ActiveContinuityDigest.IsZero() {
			return nil
		}
		if binding != c.LastBindingIncarnationID {
			return contract.ErrRecord
		}
		original, err := publicationContinuityOriginal(c, target, destination, *selected)
		if err != nil {
			return err
		}
		selected.continuity[id] = original.AttemptID
		return nil
	}}
	if err := contract.VisitOutputConfigurationSource(image.root.Domain, image.root.OutputConfiguration, source, visit); err != nil {
		return err
	}
	for id, c := range selected.coordinates {
		if !c.ActiveContinuityDigest.IsZero() && selected.continuity[id].IsZero() {
			return contract.ErrRecord
		}
	}
	return nil
}

func publicationContinuityConfiguration(configuration contract.OutputConfiguration, selected selectedPublication) (map[contract.ID]contract.ID, error) {
	origins := make(map[contract.ID]contract.ID)
	if len(configuration.Bindings) > contract.MaxOutputBindings || len(selected.markers) > contract.MaxPublicationMarkers {
		return nil, contract.ErrRecordCapacity
	}
	targets := 0
	for _, binding := range configuration.Bindings {
		targets += len(binding.Targets)
		if targets > contract.MaxOutputTargets {
			return nil, contract.ErrRecordCapacity
		}
		for _, target := range binding.Targets {
			id, err := contract.PublicationCoordinateID(configuration.DomainID, target.ServiceContractID, target.CanonicalTarget)
			if err != nil {
				return nil, err
			}
			coordinate := selected.coordinates[id]
			if coordinate.ActiveContinuityDigest.IsZero() {
				continue
			}
			if _, duplicate := origins[id]; duplicate || binding.IncarnationID != coordinate.LastBindingIncarnationID {
				return nil, contract.ErrRecord
			}
			original, err := publicationContinuityOriginal(coordinate, target, binding.DestinationID, selected)
			if err != nil {
				return nil, err
			}
			origins[id] = original.AttemptID
		}
	}
	for id, c := range selected.coordinates {
		if !c.ActiveContinuityDigest.IsZero() && origins[id].IsZero() {
			return nil, contract.ErrRecord
		}
	}
	return origins, nil
}

func (s *StateSession) publicationProofOrigins() map[contract.ID]contract.ID {
	if s == nil {
		return nil
	}
	if s.publicationProof != nil && s.publicationProof.matchesSelectedRows(s.selectedImage()) {
		return s.publicationProof.continuity
	}
	if s.publicationContinuitySource != nil {
		origins, err := s.publicationContinuitySource.derive(s.selectedImage())
		if err == nil {
			return origins
		}
	}
	return nil
}

// A partial transition can preserve exact attestation inputs without receiving
// a complete publication proof. This object can only retain/block origin IDs.
// It does not qualify Reader selection, ownership, a reservation or an effect.
type publicationContinuityProvenance struct {
	configuration contract.OutputConfigurationDescriptor
	origins       map[contract.ID]contract.ID
	rows          map[generatedRecordKey]selectedPublicationRowProof
}

func (p *publicationContinuityProvenance) derive(image *selectedImage) (map[contract.ID]contract.ID, error) {
	if p == nil || image == nil || p.configuration != image.root.OutputConfiguration || len(p.origins) > contract.MaxPublicationCoordinates {
		return nil, contract.ErrRecord
	}
	current, err := publicationSelectedRowProofs(image)
	if err != nil {
		return nil, err
	}
	origins := make(map[contract.ID]contract.ID, len(p.origins))
	for coordinate, attempt := range p.origins {
		for _, key := range []generatedRecordKey{{kind: contract.PublicationCoordinateSupportKind, id: coordinate}, {kind: contract.PublicationMarkerSupportKind, id: attempt}} {
			old, oldPresent := p.rows[key]
			now, present := current[key]
			if !oldPresent || !present || old.length != now.length || old.bodyDigest != now.bodyDigest {
				return nil, contract.ErrRecord
			}
		}
		origins[coordinate] = attempt
	}
	return origins, nil
}
