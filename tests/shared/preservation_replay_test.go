package core

import (
	"bytes"
	"fmt"
	"slices"
	"testing"

	"enkv.sh/core/contract"
	"enkv.sh/core/format"
	"enkv.sh/crypto/testsupport/custody"
)

// full_only: false
func TestCurrentSyntheticStatesColdReplay(t *testing.T) {
	for _, recovery := range []bool{false, true} {
		t.Run(fmt.Sprintf("recovery=%t", recovery), func(t *testing.T) {
			fixture := newRetainedReaderFixture(t, recovery, 2)
			selected := fixture.selected
			store := requireAdmittedMemoryStore(t, fixture.env.Store)
			input := selectedProcessFacts(t, OpenContext{admission: &selected.admission}, selected)
			input.Objects, input.Generation = store.objects, store.generation
			input.ExpectedRecipients = selected.registry()
			windows, err := selected.receiptWindows(t.Context())
			if err != nil || len(windows.Order) < 2 {
				t.Fatal("current fixture lacks mutation receipt history", err)
			}
			input.ExpectedReceiptOrder = slices.Clone(windows.Order)
			input.PreservationCase = fmt.Sprintf("current-retained/recovery=%t", recovery)
			head, err := format.DecodeHead(selected.body)
			if err != nil || head.Core.Interpretation != store.desc.Contracts.InterpretationID() || !head.MatchesProvider(store.desc.Contracts, store.desc.Checks, currentControlOf(selected).CurrentControl) {
				t.Fatal("fixture is not in the current selected provider format", err)
			}
			// The independent process receives public admissions, exact object
			// bytes and expected facts. It cannot resume work or write state.
			checkFreshProcessInput(t, input)

			// A different selected contract cannot reuse the same admission or
			// invoke the original provider's hooks, even with identical objects.
			wrong := input
			wrong.Descriptor.Contracts.Store[0] ^= 1
			session, result, rejected := openCurrentPreservationFixture(t, wrong)
			if session != nil || result != refused(AdmissionInvalid) || rejected.reads != 0 || rejected.creates != 0 || rejected.cas != 0 {
				t.Fatal("changed selected contract reached state access", result, rejected.reads, rejected.creates, rejected.cas)
			}
		})
	}
}

func assertPreservationSemantics(t testing.TB, s *StateSession, name string) {
	t.Helper()
	recovery := name == "current-retained/recovery=true"
	if name != "current-retained/recovery=false" && !recovery {
		t.Fatal("unknown current preservation case")
	}
	control := currentControlOf(s)
	authority, reader := fixtureID(s.root.Domain, "recipient"), fixtureID(s.root.Domain, "reader")
	if control.AuthorityRecipientID != authority || (control.Recovery != nil) != recovery || s.root.RecipientCount != 2 ||
		s.root.Generated.Hazards != 2 || s.root.Generated.Duties != 0 || !s.root.Generated.ActiveOwner.IsZero() {
		t.Fatal("current preservation changed Recovery, recipients or parked ownership")
	}
	if len(s.root.Names) != 2 || s.root.Names[0].Name != "generated" || s.root.Names[1].Name != "shared" {
		t.Fatal("current preservation changed the complete value set")
	}
	_, current := lifecycleEntry(t, s, "shared")
	if current.ValueSource != contract.Supplied || current.ConfidentialityClass != contract.Secret || !slices.Equal(current.Recipients, []contract.ID{authority}) {
		t.Fatal("current supplied secret or reduced membership changed")
	}
	checkSuccessorConsumer(t, s, successorConsumerInput{Binding: contract.BindingTableRow{SubjectKind: contract.OrdinaryWrapSubject, SubjectID: authority, Binding: *s.recipientRecord(authority).CurrentBinding}, Name: "shared", Value: custody.StandardValue})
	_, generated := lifecycleEntry(t, s, "generated")
	if generated.ValueSource != contract.Generated || generated.ConfidentialityClass != contract.Secret || generated.Generated.OriginAttemptID.IsZero() {
		t.Fatal("current generated secret lost its origin")
	}
	checkSuccessorConsumer(t, s, successorConsumerInput{Binding: contract.BindingTableRow{SubjectKind: contract.OrdinaryWrapSubject, SubjectID: authority, Binding: *s.recipientRecord(authority).CurrentBinding}, Name: "generated", Value: custody.StandardValue})
	work := mustSelectedGeneratedWork(t, s)
	var retained contract.ValueEntry
	retainedCount := 0
	for key, row := range work.records {
		if key.kind == contract.RetainedCanonicalSupportKind {
			body, err := contract.InspectRetainedCanonicalRecord(row.Body)
			if err != nil {
				t.Fatal("cold retained canonical body", err)
			}
			retained, err = body.Entry.Own()
			if err != nil {
				t.Fatal(err)
			}
			retainedCount++
		}
	}
	if retainedCount != 1 || retained.Name != "shared" || len(retained.Recipients) != 2 || !slices.Contains(retained.Recipients, authority) || !slices.Contains(retained.Recipients, reader) {
		t.Fatal("cold selection lost the complete retained canonical reader set")
	}
	assertPublicExclusionProtection(t, retained, *current)
	bindings, err := s.currentBindings()
	if err != nil {
		t.Fatal(err)
	}
	var recoveryRole contract.ID
	if control.Recovery != nil {
		recoveryRole = control.Recovery.RoleID
	}
	keys := custody.NewCurrentConsumer(t, fixtureID(s.root.Domain, "cold retained consumer"), authority, recoveryRole, bindings,
		contract.BindingTableRow{SubjectKind: contract.OrdinaryWrapSubject, SubjectID: reader, Binding: *s.recipientRecord(reader).CurrentBinding})
	owners := 0
	for key := range work.records {
		if key.kind != contract.GeneratedHazardSupportKind {
			continue
		}
		selection, result := s.generatedConsumerSelection(t.Context(), key.kind, key.id, retained.ValueState, reader)
		if result.Outcome != ObservedCurrent {
			t.Fatal("cold retained owner lost its exact consumer", result)
		}
		check := keys.ConsumeGenerated(t.Context(), selection, custody.StandardValue)
		if check.Code != contract.CryptoSuccess || check.Delivery != 1 || !check.ValueMatched {
			t.Fatal("cold retained owner cannot consume its unchanged secret", check)
		}
		owners++
	}
	if owners != 2 {
		t.Fatal("cold selection changed the complete retained owner set", owners)
	}
}

func openCurrentPreservationFixture(t testing.TB, input processFixture) (*StateSession, Result, *memoryStore) {
	t.Helper()
	store := &memoryStore{desc: input.Descriptor, configuration: input.Configuration, objects: input.Objects, generation: input.Generation}
	admission := processPublicAdmission(input.Domain, input.Trust, input.Descriptor, input.PublicKey, input.DomainBasis)
	if input.CurrentBasis != nil {
		admission.admission.current = input.CurrentBasis.owned()
		admission.admission.epoch = input.Epoch
	}
	session, result := Open(t.Context(), admission, store)
	return session, result, store
}

// full_only: false
func TestCurrentSyntheticStatesRefuseDamagedClosure(t *testing.T) {
	// Both closures are produced by the current selected provider. Substitution
	// uses valid current-format bytes from an independently initialized domain.
	original, other := newFixture(t, 3, false, 16), newFixture(t, 3, false, 16)
	for _, target := range []string{"head", "root", "index"} {
		for _, damage := range []string{"missing", "corrupted", "substituted"} {
			t.Run(target+"/"+damage, func(t *testing.T) {
				objects := make(map[string]stored, len(original.store.objects))
				for key, object := range original.store.objects {
					objects[key] = object
				}
				key, otherKey := original.store.desc.HeadKey, other.store.desc.HeadKey
				switch target {
				case "root":
					key = mustKey(t, original.store.desc.Prefix, original.session.head.Core.Root)
					otherKey = mustKey(t, other.store.desc.Prefix, other.session.head.Core.Root)
				case "index":
					key = mustKey(t, original.store.desc.Prefix, original.session.root.AdministrativeIndex)
					otherKey = mustKey(t, other.store.desc.Prefix, other.session.root.AdministrativeIndex)
				}
				object := objects[key]
				if len(object.Body) == 0 {
					t.Fatal("current damage target is absent")
				}
				want := IntegrityFailure
				switch damage {
				case "missing":
					delete(objects, key)
					want = EvidenceUnavailable
					if target == "head" {
						want = RootLossUnsupported
					}
				case "corrupted":
					object.Body = bytes.Clone(object.Body)
					object.Body[len(object.Body)/2] ^= 1
					objects[key] = object
				case "substituted":
					object.Body = bytes.Clone(other.store.objects[otherKey].Body)
					if len(object.Body) == 0 || bytes.Equal(object.Body, objects[key].Body) {
						t.Fatal("independent current substitution is absent or unchanged")
					}
					objects[key] = object
				}
				store := &memoryStore{desc: original.store.desc, configuration: original.store.configuration, objects: objects, generation: original.store.generation}
				readTarget := false
				store.readHook = func(readKey string, result contract.ReadResult) contract.ReadResult {
					readTarget = readTarget || readKey == key
					return result
				}
				selected, result := Open(t.Context(), original.admission, store)
				if !readTarget || selected != nil || result.Outcome != want || store.reads == 0 || store.creates != 0 || store.cas != 0 {
					t.Fatal("damaged current cold closure", result, store.reads, store.creates, store.cas)
				}
			})
		}
	}
}
