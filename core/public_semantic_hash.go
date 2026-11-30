package core

import (
	"crypto/sha256"
	"encoding/binary"
	"hash"

	"enkv.sh/core/contract"
)

// The caller's versioned label selects the field sequence. Only the explicitly
// encoded public facts participate; adapter implementations and source locations
// have no representation here.
type semanticHash struct {
	hash.Hash
	word  [8]byte
	block [4096]byte
}

func newSemanticHash(label string) semanticHash {
	h := semanticHash{Hash: sha256.New()}
	if label != "" {
		h.Write([]byte(label))
		h.Write([]byte{0})
	}
	return h
}

func (h *semanticHash) sum() contract.ID { return contract.ID(h.Sum(nil)) }

func (h *semanticHash) number(n uint64) {
	binary.BigEndian.PutUint64(h.word[:], n)
	h.Write(h.word[:])
}

func (h *semanticHash) flag(v bool) {
	if v {
		h.number(1)
	} else {
		h.number(0)
	}
}

func (h *semanticHash) presence(v bool) {
	h.word[0] = 0
	if v {
		h.word[0] = 1
	}
	h.Write(h.word[:1])
}

func (h *semanticHash) blob(v []byte) {
	h.number(uint64(len(v)))
	h.Write(v)
}

func (h *semanticHash) text(v string) {
	h.number(uint64(len(v)))
	for len(v) > 0 {
		n := copy(h.block[:], v)
		h.Write(h.block[:n])
		v = v[n:]
	}
}

func (h *semanticHash) rawID(v contract.ID) { h.Write(v[:]) }
func (h *semanticHash) id(v contract.ID)    { h.blob(v[:]) }

func (h *semanticHash) descriptor(d contract.Descriptor) {
	h.number(uint64(d.Family))
	h.rawID(d.Contracts.Store)
	h.rawID(d.Contracts.Trust)
	h.rawID(d.Contracts.KMS)
	h.rawID(d.Identity)
	h.rawID(d.Coordinate)
	h.rawID(d.NonBody)
	h.text(d.Prefix)
	h.text(d.HeadKey)
}

func hashPublicField[T any](h *semanticHash, f contract.PublicField[T], write func(T)) {
	h.number(uint64(f.State))
	if f.State == contract.PublicPresent {
		write(f.Value)
	}
}

func hashPublicNumber[T ~uint8 | ~uint16 | ~uint32 | ~uint64](h *semanticHash, f contract.PublicField[T]) {
	hashPublicField(h, f, func(v T) { h.number(uint64(v)) })
}

func hashSequence[T any](h *semanticHash, items []T, write func(T)) {
	h.number(uint64(len(items)))
	for _, item := range items {
		write(item)
	}
}

func hashPublicSequence[T any](h *semanticHash, field contract.PublicField[[]T], write func(T)) {
	hashPublicField(h, field, func(items []T) { hashSequence(h, items, write) })
}

func (h *semanticHash) publicConfiguration(v contract.PublicConfiguration) {
	hashPublicSequence(h, v.Entries, h.publicEntry)
	hashPublicSequence(h, v.Recipients, h.publicRecipient)
	hashPublicSequence(h, v.OutputBindings, h.outputBinding)
	hashPublicSequence(h, v.Routing, h.routingRule)
	hashPublicSequence(h, v.Groups, func(group []string) { hashSequence(h, group, h.text) })

	hashPublicField(h, v.Store.DomainID, h.id)
	hashPublicNumber(h, v.Store.Provider)
	hashPublicNumber(h, v.Store.ConstructionProfile)
	hashPublicField(h, v.Store.Location, h.blob)
	hashPublicField(h, v.Store.Owner, h.blob)
	hashPublicField(h, v.Authority.RecipientID, h.id)
	h.publicSigning(v.Authority.Signing)
	hashPublicField(h, v.Recovery.Enabled, h.flag)
	h.presence(v.Recovery.Signing != nil)
	if v.Recovery.Signing != nil {
		h.publicSigning(*v.Recovery.Signing)
	}
	h.presence(v.Recovery.Encryption != nil)
	if v.Recovery.Encryption != nil {
		h.publicEncryption(*v.Recovery.Encryption)
	}
}

func (h *semanticHash) publicEntry(v contract.PublicEntry) {
	h.text(v.Name)
	hashPublicNumber(h, v.Class)
	hashPublicNumber(h, v.Source)
	hashPublicNumber(h, v.InputEncoding)
	hashPublicNumber(h, v.OutputEncoding)
	hashPublicField(h, v.PlainValue, h.blob)
	hashPublicSequence(h, v.Memberships, h.id)
	h.presence(v.Generated != nil)
	if g := v.Generated; g != nil {
		hashPublicNumber(h, g.Epoch)
		hashPublicField(h, g.ConfigContractID, h.id)
		hashPublicField(h, g.ResourceContractID, h.id)
		hashPublicNumber(h, g.LifecycleMode)
		hashPublicField(h, g.ContentIntent, h.blob)
		hashPublicNumber(h, g.Retirement)
		hashPublicNumber(h, g.Completion)
	}
}

func (h *semanticHash) publicRecipient(v contract.PublicRecipient) {
	h.id(v.RecipientID)
	hashPublicField(h, v.DisplayName, h.text)
	h.publicEncryption(v.Encryption)
}

func (h *semanticHash) publicSigning(v contract.PublicSigningSettings) {
	hashPublicNumber(h, v.Provider)
	hashPublicField(h, v.Selector, h.text)
	hashPublicField(h, v.PublicKey, h.blob)
	hashPublicField(h, v.Fingerprint, h.id)
	hashPublicNumber(h, v.Role)
	hashPublicNumber(h, v.Profile)
}

func (h *semanticHash) publicEncryption(v contract.PublicEncryptionSettings) {
	hashPublicNumber(h, v.Provider)
	hashPublicField(h, v.Selector, h.text)
	hashPublicField(h, v.PublicKey, h.blob)
	hashPublicField(h, v.Fingerprint, h.id)
	hashPublicNumber(h, v.WrapProfile)
	hashPublicNumber(h, v.ProtectionClass)
}

func (h *semanticHash) policy(v contract.OutputPolicy) {
	h.text(v.ContractID)
	h.blob(v.Data)
}

func (h *semanticHash) bounds(v contract.OutputPayloadBounds) {
	h.number(uint64(v.Minimum))
	h.number(uint64(v.Maximum))
}

func (h *semanticHash) outputBinding(v contract.PublicOutputBinding) {
	h.text(v.DestinationID)
	hashPublicField(h, v.Destination, func(d contract.OutputDestination) {
		h.text(d.ConfigContractID)
		h.text(d.ServiceContractID)
		h.blob(d.CanonicalSettings)
		h.policy(d.Policy)
		h.number(uint64(d.Capabilities))
	})
	hashPublicSequence(h, v.Targets, h.outputTarget)
}

func (h *semanticHash) outputTarget(v contract.PublicOutputTarget) {
	h.text(v.EntryName)
	hashPublicField(h, v.ServiceContractID, h.text)
	hashPublicField(h, v.CanonicalTarget, h.text)
	hashPublicField(h, v.ConsumerLocator, h.text)
	hashPublicField(h, v.TargetContractID, h.text)
	hashPublicField(h, v.TargetData, h.blob)
	hashPublicField(h, v.WriteSettings, h.blob)
	hashPublicField(h, v.ConsumerParameters, h.blob)
	hashPublicField(h, v.WriteSemanticsID, h.text)
	hashPublicNumber(h, v.PayloadEncoding)
	hashPublicField(h, v.LocatorRequiresCreation, h.flag)
	hashPublicNumber(h, v.Capabilities)
	hashPublicField(h, v.CreateValueBounds, h.bounds)
	hashPublicField(h, v.WriteValueBounds, h.bounds)
	hashPublicField(h, v.ConsumerPolicy, h.policy)
}

func (h *semanticHash) routingRule(v contract.PublicRoutingRule) {
	h.number(uint64(v.Key.EntrySelector))
	h.text(v.Key.EntryName)
	hashPublicSequence(h, v.Destinations, h.text)
}
