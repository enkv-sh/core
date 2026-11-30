package core

import (
	"time"

	"enkv.sh/core/contract"
)

// These schemas list current operation facts in a fixed order. Counts and
// numeric tags are u64; IDs and variable bytes use the semantic writer's
// length framing. Optional records have a single presence byte.
func materializationInvocationIdentity(request contract.MaterializationRequest, reader *ReaderEngine, basis contract.ID, i MaterializationInstallation, deadline time.Time) contract.ID {
	h := newSemanticHash("ENKV/materialization-invocation/v3")
	h.text(contract.MaterializationOperation)
	h.id(request.RequestNonce)
	h.number(uint64(len(request.Names)))
	for _, name := range request.Names {
		h.text(name)
	}
	h.id(request.RecipientID)
	h.id(reader.expectedDomain)
	h.descriptor(reader.expectedStore)
	h.id(basis)
	h.operationSourcePins(i.SourcePins)
	h.id(i.CredentialRoute)
	h.text(i.Target.Path)
	h.id(i.Target.SurfaceID)
	h.text(i.Target.Format)
	h.text(i.Target.NativeProfile)
	h.number(uint64(deadline.UnixNano()))
	return h.sum()
}

func materializationProjectionIdentity(invocationID contract.ID, admission contract.MaterializationAdmission, entries []contract.MaterializationEntryIdentity) contract.ID {
	h := newSemanticHash("ENKV/materialization-projection/v3")
	for _, id := range []contract.ID{invocationID, admission.DomainID, admission.HEADDigest, admission.HEADRevision, admission.SnapshotID} {
		h.id(id)
	}
	h.number(uint64(admission.Recipient.SubjectKind))
	h.id(admission.Recipient.SubjectID)
	h.operationKMSBinding(admission.Recipient.Binding)
	h.number(uint64(len(entries)))
	for _, entry := range entries {
		h.text(entry.Name)
		h.number(uint64(entry.Slot))
		h.id(entry.EntryIncarnationID)
		h.id(entry.ValueStateID)
		h.number(uint64(entry.ValueSource))
		h.number(uint64(entry.ConfidentialityClass))
	}
	h.number(uint64(len(admission.Entries)))
	for _, entry := range admission.Entries {
		h.number(uint64(entry.Entry.OutputEncoding))
	}
	return h.sum()
}

func manifestRequestDigest(requestID contract.ID, request contract.ManifestRequest) contract.ID {
	h := newSemanticHash("ENKV/consumption-manifest-request/v4")
	h.id(requestID)
	r := request.Renderer
	h.text(r.Name)
	h.text(r.Version)
	for _, id := range []contract.ID{r.ProtocolID, r.DescriptorID, r.ExecutorID, r.ArtifactContractID, r.DependencyManifestID, r.ArtifactID, r.ArtifactSHA256} {
		h.id(id)
	}
	h.number(r.ArtifactLength)
	h.text(request.FormatContractID)
	h.text(request.ConfigContractID)
	h.blob(request.Settings)
	h.text(string(request.TargetMode))
	h.text(string(request.EntryMode))
	h.presence(request.ServiceFilter != nil)
	if request.ServiceFilter != nil {
		h.text(*request.ServiceFilter)
	}
	h.id(request.TargetRecipientID)
	h.number(uint64(len(request.EntryNames)))
	for _, name := range request.EntryNames {
		h.text(name)
	}
	return h.sum()
}

func planningInputDigest(public contract.PublicConfiguration, ordered []contract.PlanningInput) contract.ID {
	h := newSemanticHash("ENKV/planning-source-input/v2")
	h.publicConfiguration(public)
	h.number(uint64(len(ordered)))
	for _, input := range ordered {
		h.text(input.Name)
		h.text(string(input.Form))
		h.blob(input.SealedInput)
		h.id(input.Retained.Incarnation)
		h.id(input.Retained.Material)
	}
	return h.sum()
}

func planningRequestDigest(requestID contract.ID, i PlanningInstallation, digest contract.ID, options contract.PlanningOptions) contract.ID {
	h := newSemanticHash("ENKV/private-planning-request/v2")
	h.id(requestID)
	h.id(digest)
	h.id(i.CredentialRoute)
	for _, pair := range []contract.PlanningSourcePair{i.Sources.Trusted, i.Sources.Proposed} {
		h.id(pair.FileIdentity)
		h.id(pair.EditableDigest)
		h.id(pair.GeneratedDigest)
		h.number(pair.EditableLength)
		h.number(pair.GeneratedLength)
	}
	h.flag(options.Publish)
	h.number(uint64(options.Purpose))
	h.number(uint64(len(options.SelectedNames)))
	for _, name := range options.SelectedNames {
		h.text(name)
	}
	h.id(options.SinkID)
	return h.sum()
}

func maintenanceQueryDigest(q MaintenanceQueryIdentity) contract.ID {
	h := newSemanticHash("ENKV/maintenance-query/v2")
	h.text(q.Schema)
	h.text(q.Operation)
	for _, id := range []contract.ID{q.ExpectedDomain, q.StoreID, q.StoreDescriptorDigest, q.PublicBasisDigest} {
		h.id(id)
	}
	h.operationSourcePins(q.SourcePins)
	h.operationSourcePins(q.OutputPins)
	h.text(q.OutputPath)
	h.id(q.RequestNonce)
	h.operationMaintenanceSuccessor(q.Correlation)
	h.presence(q.Observation != nil)
	if q.Observation != nil {
		h.id(q.Observation.DomainID)
		h.id(q.Observation.Revision)
		h.id(q.Observation.Snapshot)
	}
	// Digest is the output of this schema, not a request fact.
	return h.sum()
}

func (h *semanticHash) operationSourcePins(p AdministrativeSourcePins) {
	h.id(p.FileID)
	h.number(uint64(p.Format))
	h.id(p.EditableDigest)
	h.id(p.GeneratedDigest)
	h.number(p.EditableLength)
	h.number(p.GeneratedLength)
	h.flag(p.HasGenerated)
}

func (h *semanticHash) operationKMSBinding(b contract.KMSBinding) {
	h.id(b.BindingID)
	h.id(b.BindingIncarnationID)
	h.number(b.BindingSerial)
	h.number(uint64(b.Provider))
	h.number(uint64(b.WrapProfile))
	h.number(uint64(b.ProtectionClass))
	h.text(b.KeySelector)
	h.blob(b.SPKI)
	h.id(b.Fingerprint)
}

func (h *semanticHash) operationMaintenanceSuccessor(c MaintenanceSuccessor) {
	h.number(uint64(c.OperationKind))
	h.id(c.Recipient.RecipientID)
	h.id(c.Recipient.PublicBindingDigest)
	h.text(c.Name)
	for _, id := range []contract.ID{c.FileIdentity, c.DomainID, c.OperationID, c.RequestIdentity} {
		h.id(id)
	}
	h.blob(c.SignedCandidate)
	h.blob(c.PredecessorHead)
	h.blob(c.PredecessorRoot)
	h.operationMaintenancePages(c.PredecessorPages)
	h.blob(c.CandidateRoot)
	h.operationMaintenancePages(c.CandidatePages)
	h.id(c.BeforeGeneration)
	h.id(c.AfterGeneration)
	h.number(uint64(len(c.PinDeltas)))
	for _, delta := range c.PinDeltas {
		h.text(delta.Name)
		h.id(delta.Before.Incarnation)
		h.id(delta.Before.Material)
		h.id(delta.After.Incarnation)
		h.id(delta.After.Material)
	}
	h.presence(c.Retirement != nil)
	if r := c.Retirement; r != nil {
		h.number(uint64(r.Slot))
		h.id(r.RecipientID)
		h.id(r.BeforeRecordDigest)
		h.number(uint64(r.BeforeRecordLength))
	}
	h.presence(c.RekeyTarget != nil)
	if target := c.RekeyTarget; target != nil {
		h.number(uint64(target.Slot))
		h.text(target.Name)
		h.id(target.Incarnation)
		h.id(target.Material)
		h.id(target.BeforePublicEntryDigest)
	}
}

func (h *semanticHash) operationMaintenancePages(pages []MaintenanceValuePage) {
	h.number(uint64(len(pages)))
	for _, page := range pages {
		h.number(uint64(page.Index))
		h.blob(page.Body)
	}
}
