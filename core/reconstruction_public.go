package core

import (
	"bytes"
	"context"
	"time"

	"enkv.sh/core/contract"
	"enkv.sh/core/format"
)

// anchoredPublicCandidate contains only bounded public facts. It cannot read
// selected children, admit a caller, decrypt material or mutate the Store.
// The complete closure and authority registry still need independent checks.
type anchoredPublicCandidate struct {
	failureReason contract.DiagnosticReason
	location      contract.StoreLocation
	configuration contract.StoreConfiguration
	configBody    []byte
	head          format.Head
	headBody      []byte
	headToken     contract.Token
	root          format.Root
	rootBody      []byte
	anchor        qualifiedCandidateAnchor
	deadline      time.Time
	done          <-chan struct{}
}

func candidateReadFailure(read contract.ReadResult, head bool) Result {
	switch read.Status {
	case contract.ReadMissing:
		if head {
			return failure(RootLossUnsupported, MissingSelectedObject)
		}
		return failure(EvidenceUnavailable, MissingSelectedObject)
	case contract.ReadUnavailable:
		return unavailableStoreRead(read)
	default:
		return failure(IntegrityFailure, InvalidFormat)
	}
}

// anchorPublicCandidate reads only the fixed public candidate set and checks
// that its selected signing proof is qualified by an independently configured
// public resource. The location comes from the same reader that issued GETs;
// no caller may pair an unrelated asserted location with those bytes.
func anchorPublicCandidate(ctx context.Context, source candidateReadSource, expectedDomain contract.ID,
	normal, recovery ReconstructionSigningAnchor) (anchoredPublicCandidate, Result) {
	return anchorConfiguredCandidate(ctx, source, expectedDomain, installedSigningQualifier(normal), installedSigningQualifier(recovery), nil)
}

// Reconstruction reads the helper when the installed configuration is absent.
// Ordinary readers supply its exact canonical bytes from their local settings.
func anchorConfiguredCandidate(ctx context.Context, source candidateReadSource, expectedDomain contract.ID,
	normal, recovery candidateSigningQualifier, configBody []byte) (anchoredPublicCandidate, Result) {
	var empty anchoredPublicCandidate
	if ctx == nil || ctx.Err() != nil || source == nil || normal == nil && recovery == nil {
		return empty, refused(AdmissionInvalid)
	}
	location := source.CandidateLocation()
	if !location.Contracts.Valid() || location.Contracts.Code != location.Provider || !contract.StoreLocationValid(location) {
		return empty, refused(AdmissionInvalid)
	}
	headr := readCandidateHEAD(ctx, source)
	if headr.Status != contract.ReadOK {
		return empty, candidateReadFailure(headr, true)
	}
	if !location.Checks.AcceptsToken(location.Provider, headr.Token) {
		return empty, failure(IntegrityFailure, ConstructionMismatch)
	}
	h, err := format.DecodeHead(headr.Body)
	if err != nil {
		return anchoredPublicCandidate{failureReason: contract.ReasonHeadInvalid}, failure(IntegrityFailure, InvalidFormat)
	}
	if !expectedDomain.IsZero() && h.Core.Domain != expectedDomain {
		return anchoredPublicCandidate{failureReason: contract.ReasonDomainBasisInvalid}, failure(IntegrityFailure, ConstructionMismatch)
	}
	if configBody == nil {
		configr := readCandidateConfiguration(ctx, source, h.Core.Domain, h.Core.Store)
		if configr.Status != contract.ReadOK {
			return empty, candidateReadFailure(configr, false)
		}
		if !location.Checks.AcceptsToken(location.Provider, configr.Token) {
			return empty, failure(IntegrityFailure, ConstructionMismatch)
		}
		configBody = configr.Body
	} else if contract.Hash(configBody) != h.Core.Store {
		return empty, failure(IntegrityFailure, ConstructionMismatch)
	}
	configuration, err := contract.DecodeStoreConfiguration(configBody)
	if err != nil {
		return empty, failure(IntegrityFailure, InvalidFormat)
	}
	canonical, err := contract.EncodeStoreConfiguration(configuration)
	if err != nil || !bytes.Equal(canonical, configBody) || configuration.DomainID != h.Core.Domain || !location.Checks.MatchStoreConfiguration(location, configuration) {
		return empty, failure(IntegrityFailure, ConstructionMismatch)
	}
	selectedLocation, ok := location.Checks.DecodeStoreConfiguration(configuration)
	if !ok || selectedLocation.Provider != location.Provider || selectedLocation.OwnerGuardRequired != location.OwnerGuardRequired ||
		selectedLocation.OwnerGuardRequired && selectedLocation.Owner == "" {
		return empty, failure(IntegrityFailure, ConstructionMismatch)
	}

	if h.Core.Root.Domain != h.Core.Domain {
		return empty, failure(IntegrityFailure, InvalidReference)
	}
	rootr := readCandidateRoot(ctx, source, h.Core.Root)
	if rootr.Status != contract.ReadOK {
		return empty, candidateReadFailure(rootr, false)
	}
	if !location.Checks.AcceptsToken(location.Provider, rootr.Token) {
		return empty, failure(IntegrityFailure, ConstructionMismatch)
	}
	root, err := format.DecodeRoot(rootr.Body)
	if err != nil || root.Domain != h.Core.Domain || root.Snapshot != h.Core.Root.Object {
		return empty, failure(IntegrityFailure, InvalidReference)
	}
	anchor, result := qualifyCandidateSelection(ctx, h, root, location.Contracts, location.Checks, normal, recovery)
	if result.Outcome != 0 {
		return empty, result
	}
	if location.OwnerGuardRequired {
		guarded, ok := source.(guardedCandidateHEADSource)
		if !ok {
			return empty, refused(AdmissionInvalid)
		}
		if ctx.Err() != nil {
			return empty, failure(EvidenceUnavailable, ReadUnavailable)
		}
		checked := ownCandidateRead(guarded.ReadHEADGuarded(ctx, selectedLocation.Owner), contract.MaxHeadLength, nil, 0)
		if ctx.Err() != nil {
			return empty, failure(EvidenceUnavailable, ReadUnavailable)
		}
		if checked.Status != contract.ReadOK {
			return empty, candidateReadFailure(checked, false)
		}
		if checked.Token != headr.Token || !bytes.Equal(checked.Body, headr.Body) {
			return empty, failure(Contention, DifferentSelection)
		}
	}
	deadline, _ := ctx.Deadline()
	return anchoredPublicCandidate{location: location, configuration: configuration, configBody: configBody,
		head: h, headBody: headr.Body, headToken: headr.Token, root: root, rootBody: rootr.Body, anchor: anchor,
		deadline: deadline, done: ctx.Done()}, Result{}
}
