package core

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"reflect"
	"testing"

	"enkv.sh/core/contract"
	"enkv.sh/core/format"
)

// These preimages follow Formats directly. The test supplies its complete,
// fixed expected target and action; no publication codec or production digest
// helper supplies the expected bytes. Opaque identities are bound before Send.
func publicationExpectedHash(prefix string, body []byte) contract.ID {
	return sha256.Sum256(append([]byte(prefix+"\x00"), body...))
}
func publicationExpectedBlob(body, value []byte) []byte {
	body = binary.BigEndian.AppendUint32(body, uint32(len(value)))
	return append(body, value...)
}
func publicationExpectedCoordinate(domain contract.ID, provider, slot string) contract.ID {
	b := append([]byte(nil), domain[:]...)
	b = publicationExpectedBlob(b, []byte(provider))
	return publicationExpectedHash("ENKV/PUBLICATION/COORDINATE/v3", publicationExpectedBlob(b, []byte(slot)))
}

// The inputs are the caller's independently fixed canonical policy, including
// the distinction between none and an explicit empty set.
func publicationExpectedPolicy(policy contract.OutputPolicy) []byte {
	if policy.ContractID == "" && len(policy.Data) == 0 {
		return nil
	}
	b := binary.BigEndian.AppendUint16(nil, 3)
	b = publicationExpectedBlob(b, []byte(policy.ContractID))
	return publicationExpectedBlob(b, policy.Data)
}

func publicationExpectedProjection(t testing.TB, plan *publicationPlan, target publicationTargetPlan, action uint8, expectedTarget contract.OutputTarget, birthID, deletionRowDigest contract.ID) (contract.PublicationProjection, contract.ID, contract.ID) {
	t.Helper()
	if action < contract.PublicationCreateEmpty || action > contract.PublicationDeleteOwned {
		t.Fatal("publication oracle action is outside the fixed named lifecycle")
	}
	actual, expected := target.target, expectedTarget
	if action == contract.PublicationDeleteOwned {
		// Retained deletion inputs contain the exact identity, not a selected policy.
		expected.Policy = contract.OutputPolicy{}
		expected.Capabilities = contract.OutputCapabilityDeleteOwned
		expected.CreateValueBounds, expected.WriteValueBounds = contract.OutputPayloadBounds{}, contract.OutputPayloadBounds{}
		if expected.LocatorRequiresCreation {
			expected.ConsumerLocator = ""
		}
		if birthID.IsZero() || deletionRowDigest.IsZero() {
			t.Fatal("publication oracle lacks qualified deletion inputs")
		}
	}
	if !reflect.DeepEqual(actual, expected) || target.coordinate != publicationExpectedCoordinate(plan.session.root.Domain, expectedTarget.ServiceContractID, expectedTarget.CanonicalTarget) {
		t.Fatal("publication planned target differs from complete fixed target")
	}
	if action == contract.PublicationWriteValue || action == contract.PublicationUpdatePolicy {
		if birthID.IsZero() {
			t.Fatal("publication oracle lacks qualified birth")
		}
	}
	domain := plan.session.root.Domain
	p := contract.PublicationProjection{Schema: 4, DomainID: domain, ConfigurationDigest: plan.session.root.OutputConfiguration.ConfigurationDigest, CoordinateID: publicationExpectedCoordinate(domain, expectedTarget.ServiceContractID, expectedTarget.CanonicalTarget), BindingIncarnationID: target.binding, EntryIncarnationID: expectedTarget.EntryIncarnationID, Action: action, ActingRecipientID: plan.acting}
	policy := publicationExpectedPolicy(expectedTarget.Policy)
	row := append([]byte(nil), p.EntryIncarnationID[:]...)
	for _, v := range []string{expectedTarget.ServiceContractID, expectedTarget.TargetContractID, expectedTarget.CanonicalTarget, expectedTarget.ConsumerLocator} {
		row = publicationExpectedBlob(row, []byte(v))
	}
	row = publicationExpectedBlob(row, expectedTarget.TargetData)
	row = append(row, expectedTarget.PayloadEncoding, uint8(expectedTarget.Capabilities))
	rowLabel := "ENKV/OUTPUT/TARGET-ROW/v5"
	if plan.session.root.OutputConfiguration.Schema == 5 {
		if len(expectedTarget.WriteSettings) != 0 || len(expectedTarget.ConsumerParameters) != 0 || expectedTarget.WriteSemanticsID != "" {
			t.Fatal("historical row cannot acquire current optional sections")
		}
		rowLabel = "ENKV/OUTPUT/TARGET-ROW/v3"
		if expectedTarget.LocatorRequiresCreation {
			row = append(row, 1)
		} else {
			row = append(row, 0)
		}
	} else {
		var mask byte
		if len(expectedTarget.WriteSettings) != 0 {
			mask |= 1
		}
		if len(expectedTarget.ConsumerParameters) != 0 {
			mask |= 2
		}
		if expectedTarget.WriteSemanticsID != "" {
			mask |= 4
		}
		row = append(row, mask)
		for _, section := range [][]byte{expectedTarget.WriteSettings, expectedTarget.ConsumerParameters, []byte(expectedTarget.WriteSemanticsID)} {
			if len(section) != 0 {
				row = publicationExpectedBlob(row, section)
			}
		}
	}
	for _, n := range []uint32{expectedTarget.CreateValueBounds.Minimum, expectedTarget.CreateValueBounds.Maximum, expectedTarget.WriteValueBounds.Minimum, expectedTarget.WriteValueBounds.Maximum} {
		row = binary.BigEndian.AppendUint32(row, n)
	}
	row = publicationExpectedBlob(row, policy)
	b := append([]byte(nil), domain[:]...)
	b = publicationExpectedBlob(b, []byte(target.destination))
	b = append(b, target.binding[:]...)
	b = append(b, row...)
	p.TargetRowDigest = publicationExpectedHash(rowLabel, b)
	if action == contract.PublicationDeleteOwned {
		p.TargetRowDigest = deletionRowDigest
	}
	protocol := sha256.Sum256([]byte("ENKV/OUTPUT-WIRE/v8\x00"))
	config := publicationExpectedHash("ENKV/OUTPUT/CONFIG-CONTRACT/v1", publicationExpectedBlob(nil, []byte(target.configContractID)))
	b = append(append([]byte(nil), protocol[:]...), config[:]...)
	b = publicationExpectedBlob(b, []byte(expectedTarget.ServiceContractID))
	b = publicationExpectedBlob(b, []byte(expectedTarget.TargetContractID))
	b = append(b, action)
	p.RequestContractDigest = publicationExpectedHash("ENKV/OUTPUT/REQUEST-CONTRACT/v2", b)
	if action == contract.PublicationWriteValue || action == contract.PublicationUpdatePolicy || action == contract.PublicationDeleteOwned {
		p.OwnedBirthAttemptID = birthID
	}
	if action <= contract.PublicationUpdatePolicy && len(policy) != 0 {
		b = append([]byte(nil), domain[:]...)
		p.PolicyDigest = publicationExpectedHash("ENKV/OUTPUT/POLICY/v3", publicationExpectedBlob(publicationExpectedBlob(b, []byte(expectedTarget.Policy.ContractID)), expectedTarget.Policy.Data))
	}
	if action == contract.PublicationCreateWithValue || action == contract.PublicationWriteValue {
		entry := plan.session.valueEntry(target.slot)
		if entry == nil || entry.Incarnation != expectedTarget.EntryIncarnationID {
			t.Fatal("publication oracle lacks the fixed selected value entry")
		}
		var raw, retained uint32
		var semantic contract.ID
		if entry.ConfidentialityClass == contract.Plain {
			raw, retained = entry.ContentLength, entry.RetainedLength
			b = append([]byte(nil), domain[:]...)
			b = binary.BigEndian.AppendUint16(b, target.slot)
			b = publicationExpectedBlob(b, []byte(entry.Name))
			for _, id := range []contract.ID{entry.Incarnation, entry.ValueState, entry.OriginSnapshot, entry.OriginTransition} {
				b = append(b, id[:]...)
			}
			b = append(b, entry.ValueSource, entry.ConfidentialityClass, entry.InputEncoding)
			b = binary.BigEndian.AppendUint32(b, entry.ContentLength)
			b = binary.BigEndian.AppendUint32(b, entry.RetainedLength)
			b = append(b, entry.OutputEncoding)
			b = binary.BigEndian.AppendUint16(b, uint16(len(entry.Recipients)))
			for _, id := range entry.Recipients {
				b = append(b, id[:]...)
			}
			b = publicationExpectedBlob(b, entry.ValueBytes)
			b = publicationExpectedBlob(b, nil)
			semantic = publicationExpectedHash("ENKV/CRYPTO/v2/public-member-v6", b)
		} else {
			_, payload, _, ok := plan.session.selectedValue(target.slot)
			if !ok {
				t.Fatal("missing selected secret")
			}
			raw, retained, semantic = payload.ContentLength, payload.RetainedLength, payload.SemanticCommitment
		}
		b = append([]byte(nil), domain[:]...)
		b = publicationExpectedBlob(b, []byte(target.destination))
		b = append(b, target.binding[:]...)
		b = append(b, entry.Incarnation[:]...)
		b = append(b, entry.ValueState[:]...)
		b = binary.BigEndian.AppendUint32(b, raw)
		b = append(b, entry.InputEncoding)
		b = binary.BigEndian.AppendUint32(b, retained)
		b = append(b, entry.ConfidentialityClass)
		b = append(b, semantic[:]...)
		writeSemantics := expectedTarget.WriteSemanticsID
		if writeSemantics == "" {
			writeSemantics = expectedTarget.TargetContractID
		}
		for _, v := range []string{expectedTarget.ServiceContractID, expectedTarget.CanonicalTarget, writeSemantics} {
			b = publicationExpectedBlob(b, []byte(v))
		}
		b = append(b, expectedTarget.PayloadEncoding)
		label := "ENKV/PUBLICATION/VALUE-BASIS/v4"
		if len(expectedTarget.WriteSettings) != 0 {
			label = "ENKV/PUBLICATION/VALUE-BASIS/v6"
			b = publicationExpectedBlob(b, expectedTarget.WriteSettings)
		}
		p.ValueBasisDigest = publicationExpectedHash(label, b)
	}
	b = binary.BigEndian.AppendUint16(nil, 4)
	for _, id := range []contract.ID{p.DomainID, p.ConfigurationDigest, p.CoordinateID, p.BindingIncarnationID, p.EntryIncarnationID, p.TargetRowDigest} {
		b = append(b, id[:]...)
	}
	b = append(b, action)
	for _, id := range []contract.ID{p.OwnedBirthAttemptID, p.UncertainCreateAttemptID, p.ExclusiveNamespaceDigest, p.ValueBasisDigest, p.PolicyDigest, p.RequestContractDigest, p.ActingRecipientID} {
		b = append(b, id[:]...)
	}
	commitment := publicationExpectedHash("ENKV/PUBLICATION/PROJECTION/v4", b)
	b = append([]byte(nil), p.RequestContractDigest[:]...)
	b = append(b, target.facts.ArtifactContractID[:]...)
	for _, v := range []uint16{8, 1, 3} {
		b = binary.BigEndian.AppendUint16(b, v)
	}
	return p, commitment, publicationExpectedHash("ENKV/OUTPUT/RESPONSE-CONTRACT/v2", b)
}

// Fixed literals were derived separately with Python struct.pack/hashlib after
// reproducing all eleven prior row-v3/wire6 answers. They follow the Formats
// field order: coordinate, optional Policy/v3, row-v5 W/C/N sections,
// wire8 request/response, value-basis/v4 or v6 and Projection/v4. Absent policy contributes
// a zero-length blob to the target row and a zero policy digest to the projection.
// full_only: false
func TestPublicationExpectedOracleLiterals(t *testing.T) {
	id := func(value byte) (result contract.ID) {
		for i := range result {
			result[i] = value
		}
		return result
	}
	digest := func(text string) contract.ID {
		body, err := hex.DecodeString(text)
		if err != nil || len(body) != 32 {
			t.Fatal("invalid fixed oracle digest literal")
		}
		return contract.ID(body)
	}
	for _, test := range []struct {
		name     string
		assigned bool
		pin      string
	}{
		{"declared-locator", false, "74dd03b94d8008e7259694573f6c25d95612d79428afaeddf71e976ca9d43179"},
		{"assigned-locator", true, "eb805ad2fcbbe6828449825a058caf7e8ef46ebac47d1ef878da9115cba96c06"},
	} {
		t.Run("deletion/"+test.name, func(t *testing.T) {
			c := contract.PublicationCoordinate{Schema: 7, DomainID: id(1), CoordinateID: id(2), LastBindingIncarnationID: id(3), LastEntryIncarnationID: id(4), ServiceContractID: "service", CanonicalTarget: "physical", DeletionTargetContractID: "target-contract", DeletionConfigContractID: "config-contract", DeletionTargetData: []byte{0, 255}, DeletionConsumerLocator: "physical/current", DeletionPayloadEncoding: 1, DeletionCredentialRouteContractID: "credential-route", LocatorRequiresCreation: test.assigned}
			if publicationLossExpectedDeletionTarget(c) != digest(test.pin) {
				t.Fatal("deletion pin differs from independent frame literal")
			}
			if test.assigned {
				c.DeletionConsumerLocator = "qualified/assigned-instance"
				if publicationLossExpectedDeletionTarget(c) != digest(test.pin) {
					t.Fatal("assigned returned locator changed admitted deletion pin")
				}
			}
		})
	}
	policies := map[string]contract.OutputPolicy{
		"absent":        {},
		"org":           {ContractID: "fixture/organization-policy/v1", Data: []byte{1, 7, 19}},
		"org-all":       {ContractID: "fixture/organization-policy/v1", Data: []byte{2}},
		"org-private":   {ContractID: "fixture/organization-policy/v1", Data: []byte{3}},
		"org-empty":     {ContractID: "fixture/organization-policy/v1", Data: []byte{1}},
		"local":         {ContractID: "test-policy", Data: []byte("1,9")},
		"local-reduced": {ContractID: "test-policy", Data: []byte("1")},
	}
	for _, test := range []struct{ name, body string }{
		{"absent", ""},
		{"org", "00030000001e666978747572652f6f7267616e697a6174696f6e2d706f6c6963792f763100000003010713"},
		{"org-all", "00030000001e666978747572652f6f7267616e697a6174696f6e2d706f6c6963792f76310000000102"},
		{"org-private", "00030000001e666978747572652f6f7267616e697a6174696f6e2d706f6c6963792f76310000000103"},
		{"org-empty", "00030000001e666978747572652f6f7267616e697a6174696f6e2d706f6c6963792f76310000000101"},
		{"local", "00030000000b746573742d706f6c69637900000003312c39"},
		{"local-reduced", "00030000000b746573742d706f6c6963790000000131"},
	} {
		t.Run("policy/"+test.name, func(t *testing.T) {
			if hex.EncodeToString(publicationExpectedPolicy(policies[test.name])) != test.body {
				t.Fatal("canonical policy differs from independent framing literal")
			}
		})
	}
	targets := map[string]contract.OutputTarget{
		"aws":   outputFixtureTarget("aws-secrets-manager", "arn:aws:secretsmanager:us-east-1:123456789012:secret:ENKV_P", "", contract.OutputEncodingRaw, 63, contract.OutputPolicy{}),
		"gcp":   outputFixtureTarget("gcp-secret-manager", "projects/123456789012/secrets/ENKV_P", "projects/123456789012/secrets/ENKV_P/versions/latest", contract.OutputEncodingRaw, 63, contract.OutputPolicy{}),
		"repo":  outputFixtureTarget("github-actions", "repos/acme/repo/actions/secrets/ENKV_P", "repos/acme/repo/actions/secrets/ENKV_P", contract.OutputEncodingRaw, 63, contract.OutputPolicy{}),
		"org":   outputFixtureTarget("github-actions", "orgs/acme/actions/secrets/ENKV_P", "orgs/acme/actions/secrets/ENKV_P", contract.OutputEncodingRaw, 255, contract.OutputPolicy{}),
		"env":   outputFixtureTarget("github-actions", "repos/acme/repo/environments/staging/secrets/ENKV_P", "repos/acme/repo/environments/staging/secrets/ENKV_P", contract.OutputEncodingRaw, 63, contract.OutputPolicy{}),
		"local": outputFixtureTarget("test-output/service/v1", "plain-target", "plain-target", contract.OutputEncodingRaw, 255, contract.OutputPolicy{}),
	}
	aws := targets["aws"]
	aws.LocatorRequiresCreation = true
	targets["aws"] = aws
	local := targets["local"]
	local.TargetContractID = "test-output/target/v1"
	targets["local"] = local

	awsString := aws
	awsString.WriteSettings = []byte(`{"value_type":"string"}`)
	awsString.ConsumerParameters = []byte(`{"value_type":"string"}`)
	targets["aws-string"] = awsString
	awsBinary := aws
	awsBinary.ConsumerParameters = []byte(`{"value_type":"binary"}`)
	targets["aws-binary"] = awsBinary
	localNamespace := local
	localNamespace.WriteSemanticsID = "test-output/write-semantics/v2"
	targets["local-namespace"] = localNamespace
	localConsumer := local
	localConsumer.ConsumerParameters = []byte(`{"reference":"stable"}`)
	targets["local-consumer"] = localConsumer
	localFull := localNamespace
	localFull.WriteSettings = []byte(`{"mode":"opaque"}`)
	localFull.ConsumerParameters = []byte(`{"reference":"stable"}`)
	targets["local-full"] = localFull
	localEquivalent := local
	localEquivalent.TargetContractID = "test-output/target/v2"
	localEquivalent.WriteSemanticsID = "test-output/target/v1"
	targets["local-equivalent"] = localEquivalent
	session := &StateSession{}
	session.root.Domain = id(1)
	session.root.OutputConfiguration.ConfigurationDigest = id(2)
	session.pages[0] = &format.ValueEntryPage{}
	session.pages[0].Slots[3] = &contract.ValueEntry{Name: "plain", Incarnation: id(4), ValueState: id(6), OriginSnapshot: id(7), OriginTransition: id(8), ValueSource: contract.Supplied, ConfidentialityClass: contract.Plain, Recipients: []contract.ID{id(9)}, ValueBytes: []byte("alpha"), InputEncoding: contract.InputEncodingRaw, OutputEncoding: contract.OutputEncodingRaw, ContentLength: uint32(len([]byte("alpha"))), RetainedLength: uint32(len([]byte("alpha")))}
	plan := &publicationPlan{session: session, acting: id(5)}
	for _, test := range []struct {
		name, target, policy                                                     string
		action                                                                   uint8
		schema                                                                   uint16
		coordinate, row, request, policyDigest, valueBasis, commitment, response string
	}{
		{"aws-create", "aws", "absent", 1, 7, "6874c5eabde7768246a5680d8ee90608feb81e2b0d178ae42809563ef60ccc35", "7bc8a6864a53939ba35fb0dbae9f747457b467b3196f53b88ba54c8b58578ef4", "7ac5b57e80f5e5b424378fbe86e64f476b73945efb0193126c05ea720ec9e6fd", "0000000000000000000000000000000000000000000000000000000000000000", "0000000000000000000000000000000000000000000000000000000000000000", "352e1e819b295735121e5a2a3a5ff5a4c7443703fdcac8ef6bb9758254d5dbfa", "6d74215a4a559c8e629c6c6b9f6833a898bf4c98268ffc55096c49beed32e1b5"},
		{"aws-delete-after-create", "aws", "absent", 5, 7, "6874c5eabde7768246a5680d8ee90608feb81e2b0d178ae42809563ef60ccc35", "0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c", "02201aecdceb70129f126b01ba87a287236bebc090037f09563f7b30ea649235", "0000000000000000000000000000000000000000000000000000000000000000", "0000000000000000000000000000000000000000000000000000000000000000", "d7b53b34103e89dda7724b42f55206d25a6d7cdb7829c4dad8b8d565888bcb42", "2326219a1fe64abcd1a28661423f8cedf6c9e45e296aedfa9649de2923ba828e"},
		{"aws-value-after-create", "aws", "absent", 3, 7, "6874c5eabde7768246a5680d8ee90608feb81e2b0d178ae42809563ef60ccc35", "7bc8a6864a53939ba35fb0dbae9f747457b467b3196f53b88ba54c8b58578ef4", "e49b435c725df5530891ee1accf3fe8fac28bec8e9e6c1612e8a064a0b2e9af6", "0000000000000000000000000000000000000000000000000000000000000000", "13fae83ce61bad4c1df4c181a5cfe01258f8816c1828e1866597ffa9d41b0de2", "92fc877f31ffd15340413577834551cceec112bdbfc048509d602451ec405204", "60989bac872df638514f9a45e583a911b5cbba1a65b62fe9fdb3145609f914ea"},
		{"gcp-value", "gcp", "absent", 3, 7, "365bd385810f39a1826a7499fe3ef96bab2bd97637f689cfb0444d711f04b5d3", "246311755efa0e49f0eb34afbee1a0b965ad19b356a0bdfa8f8ca82cf0f9d713", "fac67d16bf4ed7549b93222aa44568d8c9521098e86297cc5ef7e478a46f1dbf", "0000000000000000000000000000000000000000000000000000000000000000", "5e989626872f2b89c4998c8847a64b70eb5eb31e763af1effa934541fda17f5d", "e24a83d647bfb3f8570e7779abfe08d70e818c32527be87166130384e0770fa9", "7b5142c72346d49ca11342eeec4f85be24e28f8bd9005a4db49d1b54cc0b3494"},
		{"repository-create", "repo", "absent", 2, 7, "eb03736f979489703f4b0dd8c20f74ef0d42210a3c3c6f8d540d18a0787fe3ae", "95c89ce24cb1c6d9ace36434e5da2799fa4e662d664dc4605f513f9460c1e695", "0150e58c28ad0719f29aa2e99cb64998790c3e6a06a4803ee3c1eb975746670c", "0000000000000000000000000000000000000000000000000000000000000000", "28466537966c6c84dd447db03f2fedc0af7f8de6bc9735397df74c211dcae696", "819ff430baa401dbaab15f34bb77f29570c6639c70c9fb8c00aee14746fc0c2a", "9395f059bd7fad59bf3d2f5aed050a8f43c6f9b2a3cfee33abd1f77594ef136e"},
		{"organization-policy", "org", "org", 4, 7, "89190ff356e38f3825b2f8bfe63a69d3ce297556bc2df17f0b010a59dcfa2d08", "81d970245fd2e36a7f8613e2bc22ba092d8dd0ccea31aa1ddb767b7d3ccf9ce6", "029564e0352bc12c4ad88d14b4b6859ce6c5c2eab2070a19dc068c301512ece2", "4810eb74003868b43105f4d00315db06d4536aface213a6a0d99fa29591787e6", "0000000000000000000000000000000000000000000000000000000000000000", "d4684173a93e94e200c42bb7d22ba1647f82bbd6679f72643bf9944d675dd05a", "195d63ae796e8b374d47a53d22a06cf9f2d3211e42179ad374d32cbd58ca7bf1"},
		{"environment-delete", "env", "absent", 5, 7, "f2ae2f20bdfbdcb903fad5000c2cbe89beaa8b8c8188b5b7e4c4fa70a12dabbd", "0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c", "26d333bb7aef3b3e1cbcf2bc543f263aea6f3af26a9a1801bfb636c687d891a2", "0000000000000000000000000000000000000000000000000000000000000000", "0000000000000000000000000000000000000000000000000000000000000000", "6bb36fa85d6ece84ee5609fb2153207b47c499f92cb95035c93d71bb6396e50d", "7e92283aecdcd8173c113c9ad5f514a677652b8d30328dedde1b1131cd295cb2"},
		{"local-create", "local", "local", 2, 7, "1b5fe7a024c31528e9218b1a5c2c4c8b52fb75e76ba531f6cd5a53dab9b71c81", "9afc52f76e5bfcee591dba7af5db3a22d2b8c441fdba781bc9e67d6b1d6a7c8e", "543e5a48930992decaa06e4891942a602a6ee43d6b268200bb844b17d297e566", "c18f5b4e6b5c9d6e99e41145a096b6bae8ca679e4cd5d51dc66548a745e23548", "381ea50518b54bed9d062712c76a8e0db855ad7525b723f472f4eab5ada750ce", "dfec4c25b424345e3006811a8aaca3cbd566293fdccfa7809de749eade46709e", "0901336e7c28f9cc8bbbc9ba28bd8b8f0390a1af63c1a68a97b0dc36498ce986"},
		{"local-value", "local", "local", 3, 7, "1b5fe7a024c31528e9218b1a5c2c4c8b52fb75e76ba531f6cd5a53dab9b71c81", "9afc52f76e5bfcee591dba7af5db3a22d2b8c441fdba781bc9e67d6b1d6a7c8e", "cfb9884c89f2d7255c444a9929b1720e1f64ecf65ac2bcedaea6085862ca068e", "c18f5b4e6b5c9d6e99e41145a096b6bae8ca679e4cd5d51dc66548a745e23548", "381ea50518b54bed9d062712c76a8e0db855ad7525b723f472f4eab5ada750ce", "aec10c322eb444e23cd6bc3a114e413c9174c6d30a3c8352be1a201dff9752c0", "73a2ffce8351134de6098289391a1d3e70a875216f6b3d485f6f642454fea17a"},
		{"local-policy", "local", "local-reduced", 4, 7, "1b5fe7a024c31528e9218b1a5c2c4c8b52fb75e76ba531f6cd5a53dab9b71c81", "4097a8146500f723efd2cda688b75489efa5746ea1a3e5408e385ad824a9ec32", "78c4f50907b1f9f32e8ad15742ea0e0d7b2069317e2eb51e6391ca7034ae2855", "b3e6348a05011fd1c74ba3352026f14ec913bcafecdff23422902fd111f0f187", "0000000000000000000000000000000000000000000000000000000000000000", "9731864d20d325651ae741e6b979cc317f20830ed9594d43b7b5dd6ff4815c44", "cdb14a192147806b6628cf1ebf40f360e5a7ef6564576c1acf23600f5032c3cf"},
		{"local-delete", "local", "local", 5, 7, "1b5fe7a024c31528e9218b1a5c2c4c8b52fb75e76ba531f6cd5a53dab9b71c81", "0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c", "7f5538063f18ec1fc2e0802a37b4c3de43c85b2916e861456bb4ae600a5fce70", "0000000000000000000000000000000000000000000000000000000000000000", "0000000000000000000000000000000000000000000000000000000000000000", "5adff0e6fef22d89ba35b24b933f9ebe8b4789b40afecdc81495b2ffe2504590", "13bda9deae1fa294aaa4f33f478d879a22ab033b5331e1145c95e1991b77edb7"},
		{"aws-string-value", "aws-string", "absent", 3, 7, "6874c5eabde7768246a5680d8ee90608feb81e2b0d178ae42809563ef60ccc35", "547390161637b5d79a52fe039785ace2a63fc576b275231a9bb8f36103fe5a78", "e49b435c725df5530891ee1accf3fe8fac28bec8e9e6c1612e8a064a0b2e9af6", "0000000000000000000000000000000000000000000000000000000000000000", "1c36a7e98d71565a62cc3029238827febb74c26d6e3f7d67e4aaf5e0c312fc45", "9695f235e997415538a9fbd70f1df14373f0a0f59d5212dd83a616fb2b6f5ca4", "60989bac872df638514f9a45e583a911b5cbba1a65b62fe9fdb3145609f914ea"},
		{"aws-binary-value", "aws-binary", "absent", 3, 7, "6874c5eabde7768246a5680d8ee90608feb81e2b0d178ae42809563ef60ccc35", "04758b2922e506a6d81e4baa73137a3e0bfca7773df82710855f5ec59daaff89", "e49b435c725df5530891ee1accf3fe8fac28bec8e9e6c1612e8a064a0b2e9af6", "0000000000000000000000000000000000000000000000000000000000000000", "13fae83ce61bad4c1df4c181a5cfe01258f8816c1828e1866597ffa9d41b0de2", "1aad4fa18fd5d5a6874e187955a51bc6669b35616eda80726b2a598bac6b4574", "60989bac872df638514f9a45e583a911b5cbba1a65b62fe9fdb3145609f914ea"},
		{"local-namespace-value", "local-namespace", "local", 3, 7, "1b5fe7a024c31528e9218b1a5c2c4c8b52fb75e76ba531f6cd5a53dab9b71c81", "56cdbf4a6e21803052fbbbaf1e87e2adcfb5025f636d52743c017d9e5afa57cb", "cfb9884c89f2d7255c444a9929b1720e1f64ecf65ac2bcedaea6085862ca068e", "c18f5b4e6b5c9d6e99e41145a096b6bae8ca679e4cd5d51dc66548a745e23548", "be1d5c2a5627503f6af3924a9d391ba817b3976e79a5ffeed3c36df26ae76ef4", "88fa8040a5da24601f21ea77a91b534310dc2deb61aecdb146c09e6268580d6c", "73a2ffce8351134de6098289391a1d3e70a875216f6b3d485f6f642454fea17a"},
		{"local-consumer-value", "local-consumer", "local", 3, 7, "1b5fe7a024c31528e9218b1a5c2c4c8b52fb75e76ba531f6cd5a53dab9b71c81", "4ae7bd65ead919112df611647cc49d0dcce7e14aef589a754d4295c7ec3e29a6", "cfb9884c89f2d7255c444a9929b1720e1f64ecf65ac2bcedaea6085862ca068e", "c18f5b4e6b5c9d6e99e41145a096b6bae8ca679e4cd5d51dc66548a745e23548", "381ea50518b54bed9d062712c76a8e0db855ad7525b723f472f4eab5ada750ce", "144241ecf370ed2a42c82ffcf4568854bae42415d9749c245948091d7ce47148", "73a2ffce8351134de6098289391a1d3e70a875216f6b3d485f6f642454fea17a"},
		{"local-full-value", "local-full", "local", 3, 7, "1b5fe7a024c31528e9218b1a5c2c4c8b52fb75e76ba531f6cd5a53dab9b71c81", "c5c5eef46c29831cad8abd0696b86b414996e0cfa829c1e4d789612e7751c9d6", "cfb9884c89f2d7255c444a9929b1720e1f64ecf65ac2bcedaea6085862ca068e", "c18f5b4e6b5c9d6e99e41145a096b6bae8ca679e4cd5d51dc66548a745e23548", "f47e0995681451daa59e8221c3269037294b94ca0576e873f2d17207b0c42e9f", "8a7871451d657ad31d6ffe8122cb2bfe295ce2ae57f389b1ea4593f01c3551fd", "73a2ffce8351134de6098289391a1d3e70a875216f6b3d485f6f642454fea17a"},
		{"retained-aws-value", "aws", "absent", 3, 5, "6874c5eabde7768246a5680d8ee90608feb81e2b0d178ae42809563ef60ccc35", "5e91175e4775c32482a7f10328edfab3603de9ae798ae7f903e0bb6127e4c223", "e49b435c725df5530891ee1accf3fe8fac28bec8e9e6c1612e8a064a0b2e9af6", "0000000000000000000000000000000000000000000000000000000000000000", "13fae83ce61bad4c1df4c181a5cfe01258f8816c1828e1866597ffa9d41b0de2", "89cf28f3ff762b57f56919c92d0091e58ebc81a04cddbd88b44514abedd096a6", "60989bac872df638514f9a45e583a911b5cbba1a65b62fe9fdb3145609f914ea"},
		{"local-equivalent-value", "local-equivalent", "local", 3, 7, "1b5fe7a024c31528e9218b1a5c2c4c8b52fb75e76ba531f6cd5a53dab9b71c81", "c7706dc0da0672b39cc53e8188058b73e2c24b49f2d55cf314b8f89f02432460", "483270968d379c3af347f8938bf8bb3cad95c03016f9d94c4d3824cf44b61d10", "c18f5b4e6b5c9d6e99e41145a096b6bae8ca679e4cd5d51dc66548a745e23548", "381ea50518b54bed9d062712c76a8e0db855ad7525b723f472f4eab5ada750ce", "1ca6870ece0c132b7d804bb45f1f72d225da64973788a38f7ecec05a48ca4d7d", "bdf98d9979b565f0c710525c7b33a3f76c359774d923d8629a5e1fccbfe34122"},
	} {
		t.Run("projection/"+test.name, func(t *testing.T) {
			session.root.OutputConfiguration.Schema = test.schema
			expectedTarget := targets[test.target]
			expectedTarget.EntryIncarnationID = id(4)

			expectedTarget.Policy = policies[test.policy]
			target := publicationTargetPlan{destination: "destination", configContractID: publicationTestConfigContract, binding: id(3), slot: 3, target: expectedTarget, coordinate: digest(test.coordinate), facts: publicationActionFacts{ArtifactContractID: id(10)}}
			if test.action == contract.PublicationDeleteOwned {
				target.target.Policy = contract.OutputPolicy{}
				target.target.Capabilities = contract.OutputCapabilityDeleteOwned
				target.target.CreateValueBounds, target.target.WriteValueBounds = contract.OutputPayloadBounds{}, contract.OutputPayloadBounds{}
			}
			// In the original fresh-create plan retained birth is empty, even for the
			// following policy and value actions. The caller's preallocated create ID
			// must supply their birth, rather than that empty predecessor field.
			if !target.retained.OwnedBirthAttemptID.IsZero() {
				t.Fatal("literal fixture has a retained birth")
			}
			projection, commitment, response := publicationExpectedProjection(t, plan, target, test.action, expectedTarget, id(11), id(12))
			expected := contract.PublicationProjection{Schema: 4, DomainID: id(1), ConfigurationDigest: id(2), CoordinateID: digest(test.coordinate), BindingIncarnationID: id(3), EntryIncarnationID: id(4), TargetRowDigest: digest(test.row), Action: test.action, ValueBasisDigest: digest(test.valueBasis), PolicyDigest: digest(test.policyDigest), RequestContractDigest: digest(test.request), ActingRecipientID: id(5)}
			if test.action >= contract.PublicationWriteValue {
				expected.OwnedBirthAttemptID = id(11)
			}
			if projection != expected || commitment != digest(test.commitment) || response != digest(test.response) {
				t.Fatalf("independent projection literal differs: fields=%t commitment=%t response=%t", projection == expected, commitment == digest(test.commitment), response == digest(test.response))
			}
			if got := publicationExpectedCoordinate(id(1), expectedTarget.ServiceContractID, expectedTarget.CanonicalTarget); got != digest(test.coordinate) {
				t.Fatal("coordinate differs from independent named-provider literal")
			}
			if test.target == "local" {
				target.retained.OwnedBirthAttemptID, target.retained.DeletionTargetRowDigest = id(11), id(12)
				localCommitment, localResponse := publicationScenarioCommitment(t, plan, target, test.action, expectedTarget.WriteSettings)
				if localCommitment != commitment || localResponse != response {
					t.Fatal("local fixed wrapper changed")
				}
			}
		})
	}
}
