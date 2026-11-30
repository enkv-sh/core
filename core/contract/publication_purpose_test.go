package contract

import (
	"bytes"
	"testing"
)

// full_only: false
func TestOutputPurposeSectionsBoundedAcrossReaders(t *testing.T) {
	for _, mutate := range []struct {
		name   string
		change func(*OutputTarget)
	}{
		{"duplicate-write-key", func(v *OutputTarget) { v.WriteSettings = []byte(`{"x":1,"x":2}`) }},
		{"whitespace-consumer", func(v *OutputTarget) { v.ConsumerParameters = []byte(`{ "x":1}`) }},
		{"empty-write-object", func(v *OutputTarget) { v.WriteSettings = []byte(`{}`) }},
		{"default-namespace", func(v *OutputTarget) { v.WriteSemanticsID = v.TargetContractID }},
		{"combined-excess", func(v *OutputTarget) {
			v.TargetData = bytes.Repeat([]byte{1}, MaxOutputTargetDataBytes)
			v.ConsumerParameters = []byte(`{"x":1}`)
		}},
	} {
		t.Run(mutate.name, func(t *testing.T) {
			target := outputTestTarget(3, "s", OutputPolicy{})
			mutate.change(&target)
			if _, err := OutputTargetRowLength(target); err == nil {
				t.Fatal("invalid purpose section reached storage")
			}
			target.EntryIncarnationID = ID{}
			binding := NormalOutputBinding{DestinationID: "d", Destination: outputTestDestination(OutputPolicy{}), Targets: []NormalOutputTarget{{Name: "entry", Target: target}}}
			if _, err := EncodeNormalOutputBinding(binding); err == nil {
				t.Fatal("invalid purpose section reached source")
			}
		})
	}
	target := outputTestTarget(3, "s", OutputPolicy{})
	target.ConsumerParameters = []byte(`{"number":9007199254740993,"unicode":"\uD83D\uDE00"}`)
	target.TargetData = bytes.Repeat([]byte{1}, MaxOutputTargetDataBytes-4-len(target.ConsumerParameters))
	configuration := OutputConfiguration{Schema: OutputConfigurationSchema, DomainID: publicationTestID(1), Bindings: []OutputBinding{{DestinationID: "d", IncarnationID: publicationTestID(2), Destination: outputTestDestination(OutputPolicy{}), Targets: []OutputTarget{target}}}}
	body, err := EncodeOutputConfiguration(configuration)
	if err != nil {
		t.Fatal("exact combined allowance refused", err)
	}
	descriptor, parts, err := SplitOutputConfiguration(configuration.DomainID, body)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateOutputConfigurationSource(configuration.DomainID, descriptor, func(i uint16) (OutputConfigurationSlice, error) { return parts[i], nil }); err != nil {
		t.Fatal("nonmaterializing reader refused valid purpose data", err)
	}
	decoded, _, err := InspectOutputConfiguration(configuration.DomainID, body)
	if err != nil || !bytes.Equal(decoded.Bindings[0].Targets[0].ConsumerParameters, target.ConsumerParameters) {
		t.Fatal("consumer bytes changed", err)
	}
}

// full_only: false
func TestPublicationDeletionAndContinuityIndependentVectors(t *testing.T) {
	coordinate := PublicationCoordinate{Schema: 5, DomainID: publicationTestID(1), CoordinateID: publicationContractVectorID(t, "89c14e79480288b15259766c1773d537b636e19c0fcb8c928352f9058d97f6f5"), ServiceContractID: "p", CanonicalTarget: "s", LastBindingIncarnationID: publicationTestID(2), LastEntryIncarnationID: publicationTestID(3), DeletionDestinationID: "d", DeletionConsumerLocator: "c", DeletionTargetContractID: "q", DeletionConfigContractID: "config", DeletionCredentialRouteContractID: "route", DeletionTargetData: []byte("public"), DeletionPayloadEncoding: OutputEncodingRaw, DeletionTargetRowDigest: publicationContractVectorID(t, "d8218c44e69ee83823a1aa91c489e1cd80b7b6b0c5156467600a5b38179cfd3c")}
	// Derived with Python hashlib/struct from the documented tuple, independently
	// of the production digest writers and the selected-state encoder.
	wantDeletion := publicationContractVectorID(t, "83de0d1d00b7974c0fac0f5e878b70f674755e23a62fc6c920fdfd25cc741070")
	digest, err := PublicationDeletionTargetDigest(coordinate)
	if err != nil || digest != wantDeletion {
		t.Fatal("deletion input commitment differs", err)
	}
	target := outputTestTarget(3, "s", OutputPolicy{})
	target.TargetContractID = "q/v2"
	target.TargetData = []byte("public2")
	wantContinuity := publicationContractVectorID(t, "925595786ce4f9d663e5956798d646769b4b791f05c37e9fc2b65599733840c9")
	digest, err = PublicationTargetContinuityDigest(coordinate, target, publicationTestID(6))
	if err != nil || digest != wantContinuity {
		t.Fatal("continuity input commitment differs", err)
	}
	coordinate.Schema = PublicationCoordinateSchema
	coordinate.DeletionTargetDigest = wantDeletion
	coordinate.ActiveContinuityDigest = wantContinuity
	if !PublicationTargetContinuityValid(coordinate, target, publicationTestID(6)) {
		t.Fatal("exact selected input refused")
	}
	target.WriteSettings = []byte(`{"field":"text"}`)
	target.ConsumerParameters = []byte(`{"read":"text"}`)
	if !PublicationTargetContinuityValid(coordinate, target, publicationTestID(6)) {
		t.Fatal("public settings changed resource identity")
	}
	if PublicationTargetContinuityValid(coordinate, target, publicationTestID(7)) {
		t.Fatal("another original attempt substituted")
	}
	target.TargetData = []byte("another")
	if PublicationTargetContinuityValid(coordinate, target, publicationTestID(6)) {
		t.Fatal("different resource data substituted")
	}
}

// full_only: false
func TestPublicationAssignedDeletionDigestExcludesReturnedLocator(t *testing.T) {
	coordinate, _ := publicationRecordFixture(t)
	coordinate.LocatorRequiresCreation = true
	coordinate.DeletionConsumerLocator = ""
	before, err := PublicationDeletionTargetDigest(coordinate)
	if err != nil {
		t.Fatal(err)
	}
	coordinate.DeletionConsumerLocator = "assigned/resource"
	after, err := PublicationDeletionTargetDigest(coordinate)
	if err != nil || before != after {
		t.Fatal("returned locator changed normalized deletion facts", err)
	}
	coordinate.LocatorRequiresCreation = false
	static, err := PublicationDeletionTargetDigest(coordinate)
	if err != nil || static == after {
		t.Fatal("static locator omitted from deletion facts", err)
	}
}

// full_only: false
func TestGeneratedOutputPreservesSelectedResourceContinuity(t *testing.T) {
	witness, public, coordinate, marker := generatedOutputFixture(t)
	target := &witness.Before.Bindings[0].Targets[0]
	target.TargetContractID = "profile/next"
	target.TargetData = []byte("next-format")
	coordinate.Schema = PublicationCoordinateSchema
	var err error
	coordinate.DeletionTargetDigest, err = PublicationDeletionTargetDigest(coordinate)
	if err != nil {
		t.Fatal(err)
	}
	coordinate.ActiveContinuityDigest, err = PublicationTargetContinuityDigest(coordinate, *target, marker.AttemptID)
	if err != nil {
		t.Fatal(err)
	}
	for i := range witness.Rows.Records {
		if witness.Rows.Records[i].Kind == PublicationCoordinateSupportKind {
			witness.Rows.Records[i].Body, err = EncodePublicationCoordinate(coordinate)
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	refreshGeneratedOutputFixture(t, witness, &public)
	plans := []GeneratorValueEntryPlan{{InputEncoding: InputEncodingRaw, OutputEncoding: OutputEncodingRaw, Name: "entry", Slot: 0, EntryIncarnationID: coordinate.LastEntryIncarnationID}}
	for _, remove := range []bool{false, true} {
		owned, err := witness.Own(public)
		if err != nil {
			t.Fatal(err)
		}
		if remove {
			owned.Bindings = nil
			owned.Routes = nil
			owned.Groups = nil
		}
		rows, _, err := owned.Rebind(publicationTestID(82), plans)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, row := range rows.Records {
			if row.Kind != PublicationCoordinateSupportKind {
				continue
			}
			found = true
			got, err := InspectPublicationCoordinate(row.Body)
			if err != nil {
				t.Fatal(err)
			}
			if remove {
				if got.BindingState != PublicationBindingRetired || !got.ActiveContinuityDigest.IsZero() {
					t.Fatal("retired relation retained active attestation")
				}
			} else if got.ActiveContinuityDigest != coordinate.ActiveContinuityDigest {
				t.Fatal("generated checkpoint lost selected attestation")
			}
			if got.DeletionTargetDigest != coordinate.DeletionTargetDigest || !bytes.Equal(got.DeletionTargetData, coordinate.DeletionTargetData) {
				t.Fatal("generated checkpoint changed immutable deletion facts")
			}
		}
		if !found {
			t.Fatal("generated checkpoint dropped coordinate")
		}
	}
}

// full_only: false
func TestOutputPurposeMasksRefuseInvalidCurrentRows(t *testing.T) {
	target := outputTestTarget(3, "s", OutputPolicy{})
	configuration := OutputConfiguration{Schema: OutputConfigurationSchema, DomainID: publicationTestID(1), Bindings: []OutputBinding{{DestinationID: "d", IncarnationID: publicationTestID(2), Destination: outputTestDestination(OutputPolicy{}), Targets: []OutputTarget{target}}}}
	image, err := EncodeOutputConfiguration(configuration)
	if err != nil {
		t.Fatal(err)
	}
	row, err := encodeOutputTargetRow(target)
	if err != nil {
		t.Fatal(err)
	}
	position := bytes.Index(image, row)
	if position < 0 {
		t.Fatal("target row missing")
	}
	// ID, four one-byte strings, six opaque bytes, encoding and capabilities.
	maskOffset := position + 32 + 4*5 + 4 + 6 + 2
	for _, change := range []struct {
		name    string
		mask    byte
		section []byte
	}{
		{"unknown-bit", 8, nil},
		{"present-empty-write", 1, []byte{0, 0, 0, 0}},
		{"present-default-namespace", 4, []byte{0, 0, 0, 1, 'q'}},
	} {
		t.Run(change.name, func(t *testing.T) {
			damaged := bytes.Clone(image[:maskOffset])
			damaged = append(damaged, change.mask)
			damaged = append(damaged, change.section...)
			damaged = append(damaged, image[maskOffset+1:]...)
			if _, _, err := InspectOutputConfiguration(configuration.DomainID, damaged); err == nil {
				t.Fatal("invalid purpose row accepted")
			}
		})
	}
}
