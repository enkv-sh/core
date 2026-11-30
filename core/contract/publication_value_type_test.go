package contract

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"os"
	"reflect"
	"testing"
)

// full_only: false
func TestOutputConfigurationValueTypeSchema(t *testing.T) {
	domain := publicationTestID(1)
	legacy := OutputConfiguration{Schema: 5, DomainID: domain, Routes: []OutputRoute{}, Bindings: []OutputBinding{{DestinationID: "d", IncarnationID: publicationTestID(2), Destination: outputTestDestination(OutputPolicy{}), Targets: []OutputTarget{outputTestTarget(3, "s", OutputPolicy{})}}}}
	old, err := EncodeOutputConfiguration(legacy)
	if err != nil {
		t.Fatal(err)
	}
	current := cloneOutputConfiguration(legacy)
	current.Schema = OutputConfigurationSchema
	current.Bindings[0].Targets[0].WriteSettings = []byte(`{"value_type":"string"}`)
	current.Bindings[0].Targets[0].ConsumerParameters = []byte(`{"field":"text"}`)
	body, err := EncodeOutputConfiguration(current)
	if err != nil {
		t.Fatal(err)
	}
	expectedGrowth := 8 + len(current.Bindings[0].Targets[0].WriteSettings) + len(current.Bindings[0].Targets[0].ConsumerParameters)
	if len(body) != len(old)+expectedGrowth {
		t.Fatal("purpose framing differs")
	}
	for _, configuration := range []OutputConfiguration{legacy, current} {
		image, err := EncodeOutputConfiguration(configuration)
		if err != nil {
			t.Fatal(err)
		}
		decoded, _, err := InspectOutputConfiguration(domain, image)
		if err != nil || !reflect.DeepEqual(decoded, configuration) {
			t.Fatal("source roundtrip differs", err)
		}
		descriptor, parts, err := SplitOutputConfiguration(domain, image)
		if err != nil {
			t.Fatal(err)
		}
		label, sliceLabel := "ENKV/OUTPUT/CONFIGURATION/v5\x00", "ENKV/OUTPUT/CONFIGURATION-SLICE/v5\x00"
		if configuration.Schema == OutputConfigurationSchema {
			label, sliceLabel = "ENKV/OUTPUT/CONFIGURATION/v7\x00", "ENKV/OUTPUT/CONFIGURATION-SLICE/v7\x00"
		}
		preimage := append([]byte(label), domain[:]...)
		preimage = binary.BigEndian.AppendUint32(preimage, uint32(len(image)))
		preimage = append(preimage, image...)
		digest := sha256.Sum256(preimage)
		if descriptor.ConfigurationDigest != digest {
			t.Fatal("image preimage differs")
		}
		slicePreimage := append([]byte(sliceLabel), domain[:]...)
		slicePreimage = append(slicePreimage, digest[:]...)
		slicePreimage = append(slicePreimage, 0, 0)
		id, err := OutputConfigurationSliceIDForSchema(configuration.Schema, domain, digest, 0)
		if err != nil || id != sha256.Sum256(slicePreimage) {
			t.Fatal("slice preimage differs", err)
		}
		streamed, err := InspectOutputConfigurationSource(domain, descriptor, func(i uint16) (OutputConfigurationSlice, error) { return parts[i], nil })
		if err != nil || !reflect.DeepEqual(streamed, configuration) {
			t.Fatal("stream differs", err)
		}
		bad := parts[0]
		bad.Schema = 12 - descriptor.Schema
		if ValidateOutputConfigurationSource(domain, descriptor, func(uint16) (OutputConfigurationSlice, error) { return bad, nil }) == nil {
			t.Fatal("mixed source accepted")
		}
	}
	legacy.Bindings[0].Targets[0].WriteSettings = []byte(`{"mode":1}`)
	if _, err := EncodeOutputConfiguration(legacy); err == nil {
		t.Fatal("old source erased write settings")
	}
}

// full_only: false
func TestPublicationValueTypeIndependentDigests(t *testing.T) {
	target := outputTestTarget(3, "s", OutputPolicy{})
	basis := PublicationValueBasis{EntryIncarnationID: target.EntryIncarnationID, ValueStateID: publicationTestID(4), ContentLength: 5, InputEncoding: InputEncodingRaw, RetainedLength: 5, ConfidentialityClass: Plain, SemanticCommitment: publicationTestID(5)}
	domain, binding := publicationTestID(1), publicationTestID(2)
	wantLegacy := publicationContractVectorID(t, "ad1ea29847d737672cf9585f51504f114c1e49ea0c845f9b6df3ba7779a5ac17")
	got, err := PublicationValueBasisDigest(domain, "d", binding, target, basis)
	if err != nil || got != wantLegacy {
		t.Fatal("released value preimage differs", err)
	}
	oldRow, err := PublicationTargetRowDigestForSchema(5, domain, "d", binding, target)
	if err != nil || oldRow != publicationContractVectorID(t, "d8218c44e69ee83823a1aa91c489e1cd80b7b6b0c5156467600a5b38179cfd3c") {
		t.Fatal("released birth preimage differs", err)
	}
	target.WriteSettings = []byte(`{"value_type":"string"}`)
	want := publicationContractVectorID(t, "34fc10e7180975682ee3725ab14b5621234c2459cd121f27f46e03e17bd1d048")
	got, err = PublicationValueBasisDigest(domain, "d", binding, target, basis)
	if err != nil || got != want {
		t.Fatal("write settings preimage differs", err)
	}
	selected, err := PublicationSelectedValueDigest(domain, got, publicationTestID(6), publicationTestID(7))
	if err != nil || selected != publicationContractVectorID(t, "c7e0d674dd18976e1202ef3a9d4c2da2d7c48f32159bebf2a5fd4602ece46f98") {
		t.Fatal("selected write witness differs", err)
	}
	before := target
	rowBefore, err := PublicationTargetRowDigest(domain, "d", binding, target)
	if err != nil {
		t.Fatal(err)
	}
	target.ConsumerParameters = []byte(`{"field":"text","number":9007199254740993}`)
	consumerBasis, err := PublicationValueBasisDigest(domain, "d", binding, target, basis)
	if err != nil || consumerBasis != want {
		t.Fatal("consumer metadata changed write equality", err)
	}
	rowAfter, err := PublicationTargetRowDigest(domain, "d", binding, target)
	if err != nil || rowAfter == rowBefore || target.Equal(before) {
		t.Fatal("selected row omitted consumer metadata", err)
	}
	target.TargetContractID = "q/v2"
	target.WriteSemanticsID = "q"
	equivalent, err := PublicationValueBasisDigest(domain, "d", binding, target, basis)
	if err != nil || equivalent != want {
		t.Fatal("compatible record format changed write semantics", err)
	}
	target.WriteSemanticsID = "r"
	changed, err := PublicationValueBasisDigest(domain, "d", binding, target, basis)
	if err != nil || changed != publicationContractVectorID(t, "fc62454b7add306399e60bcfd3094de4ce1eb76e9502e23504460c4efff71b8a") {
		t.Fatal("semantic namespace omitted", err)
	}
}

// full_only: false
func TestReleasedBinaryOutputConfiguration(t *testing.T) {
	names := []string{"configuration", "descriptor", "slice"}
	hashes := []string{
		"fd20956eff5bb8e8864d17f44c48d57eb799782817acae21b65d6da7e8a5b9a9",
		"ee863edf80e67dd1af3b48ee1f03bc9595e2452c0c1028942843975b16fa6069",
		"954de1961bd8a794287ecab4692ad06a99e09b790216293ca4d3b7308956432c",
	}
	files := make([][]byte, len(names))
	for i, name := range names {
		body, err := os.ReadFile("testdata/released-binary-beta2-output-" + name + ".bin")
		if err != nil || sha256.Sum256(body) != publicationContractVectorID(t, hashes[i]) {
			t.Fatal("released fixture identity differs", name, err)
		}
		files[i] = body
	}
	domain := publicationContractVectorID(t, "0732b1ef859d115e0534b84677f88970a44ae4279806ed54a675d9d1939f5284")
	descriptor, err := InspectOutputConfigurationDescriptor(files[1])
	if err != nil || descriptor.Schema != 5 || descriptor.ConfigurationDigest != publicationContractVectorID(t, "464516ec200146c9a29a00af95fa8c30eda1a89306e561859528b6b9f380cd3b") {
		t.Fatal("released descriptor differs", err)
	}
	slice, err := InspectOutputConfigurationSlice(files[2])
	if err != nil || slice.Schema != 5 || !bytes.Equal(slice.SliceBytes, files[0]) {
		t.Fatal("released slice differs", err)
	}
	id, err := OutputConfigurationSliceIDForSchema(5, domain, descriptor.ConfigurationDigest, 0)
	if err != nil || id != publicationContractVectorID(t, "b0c8fa63b3a2ff8f16f74101674d258e74548d27b4e08e4b7eb126dc1f553867") {
		t.Fatal("released slice lookup differs", err)
	}
	selected, err := InspectOutputConfigurationSource(domain, descriptor, func(uint16) (OutputConfigurationSlice, error) { return slice, nil })
	if err != nil || selected.Schema != 5 || len(selected.Bindings) != 1 || len(selected.Bindings[0].Targets) != 1 || len(selected.Bindings[0].Targets[0].WriteSettings) != 0 {
		t.Fatal("released selected meaning differs", err)
	}
	image, err := EncodeOutputConfiguration(selected)
	if err != nil || !bytes.Equal(image, files[0]) {
		t.Fatal("released exact representation changed", err)
	}
	if err := ValidateOutputConfigurationAgainstDescriptor(selected, descriptor); err != nil {
		t.Fatal("released descriptor comparison differs", err)
	}
	damaged := bytes.Clone(files[0])
	damaged[len(damaged)-1] ^= 1
	bad := slice
	bad.SliceBytes = damaged
	if err := ValidateOutputConfigurationSource(domain, descriptor, func(uint16) (OutputConfigurationSlice, error) { return bad, nil }); err == nil {
		t.Fatal("damaged released bytes accepted")
	}
}

// full_only: false
func TestPublicationCoordinateRetainsBirthValueType(t *testing.T) {
	legacy, _ := publicationRecordFixture(t)
	old, err := EncodePublicationCoordinate(legacy)
	if err != nil {
		t.Fatal(err)
	}
	current := legacy
	current.Schema = PublicationCoordinateSchema
	current.DeletionTargetDigest, err = PublicationDeletionTargetDigest(current)
	if err != nil {
		t.Fatal(err)
	}
	current.ActiveContinuityDigest = publicationTestID(9)
	body, err := EncodePublicationCoordinate(current)
	if err != nil {
		t.Fatal(err)
	}
	want := append([]byte(nil), old[:len(old)-33]...)
	want[1] = byte(PublicationCoordinateSchema)
	want = append(want, 3)
	want = append(want, current.DeletionTargetDigest[:]...)
	want = append(want, current.ActiveContinuityDigest[:]...)
	want = append(want, old[len(old)-33:]...)
	if !bytes.Equal(body, want) {
		t.Fatal("coordinate purpose framing differs")
	}
	decoded, err := InspectPublicationCoordinate(body)
	if err != nil || !reflect.DeepEqual(decoded, current) {
		t.Fatal("coordinate purpose roundtrip differs", err)
	}
	current.Schema = 5
	if _, err := EncodePublicationCoordinate(current); err == nil {
		t.Fatal("old schema erased new commitments")
	}
}

// full_only: false
func TestNormalOutputBindingPreservesHistoricalValueType(t *testing.T) {
	target := outputTestTarget(3, "s", OutputPolicy{})
	target.EntryIncarnationID = ID{}
	binding := NormalOutputBinding{DestinationID: "d", Destination: outputTestDestination(OutputPolicy{}), Targets: []NormalOutputTarget{{Name: "entry", Target: target}}}
	legacy, _, err := normalOutputBindingSchema(binding, true, 2)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := InspectNormalOutputBinding(legacy.b)
	if err != nil || !reflect.DeepEqual(decoded, binding) {
		t.Fatal("released named carrier differs", err)
	}
	binding.Targets[0].Target.WriteSettings = []byte(`{"mode":"string"}`)
	current, err := EncodeNormalOutputBinding(binding)
	if err != nil {
		t.Fatal(err)
	}
	if len(current) != len(legacy.b)+4+len(binding.Targets[0].Target.WriteSettings) {
		t.Fatal("named carrier framing differs")
	}
	decoded, err = InspectNormalOutputBinding(current)
	if err != nil || !reflect.DeepEqual(decoded, binding) {
		t.Fatal("current named carrier differs", err)
	}
}

// full_only: false
func TestOutputTransitionPreservesUnchangedReleasedImage(t *testing.T) {
	before := OutputConfiguration{Schema: 5, DomainID: publicationTestID(1)}
	transition := NormalOutputTransition{Before: before}
	plan := IdentityPlan{Operation: publicationTestID(2)}
	after, descriptor, _, err := transition.ConfigurationAfter(plan)
	if err != nil || after.Schema != 5 || descriptor.Schema != 5 || !after.SameDeclaration(before) {
		t.Fatal("unchanged released declaration changed", err)
	}
	transition.Bindings = []NormalOutputBinding{{DestinationID: "d", Destination: outputTestDestination(OutputPolicy{})}}
	after, descriptor, _, err = transition.ConfigurationAfter(plan)
	if err != nil || after.Schema != OutputConfigurationSchema || descriptor.Schema != OutputConfigurationSchema || after.SameDeclaration(before) {
		t.Fatal("changed declaration retained old schema", err)
	}
}
