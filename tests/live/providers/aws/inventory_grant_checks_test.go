package core

import (
	"context"
	"os"
	"reflect"
	"strings"
	"testing"

	"enkv.sh/core/contract"
)

func failedAWSCleanupInventory(t *testing.T, afterEffect bool, otherOwned ...bool) (*objectInventory, *memoryStore, string, []byte) {
	t.Helper()
	inventory, store := testInventory(t)
	store.configure(t, contract.AWS, store.configuration.DomainID)
	key, body := inventory.image.Prefix+"/aws-recover", []byte("owned AWS fixture")
	ctx := context.Background()
	if result := inventory.write(ctx, key, body, "create", func() contract.WriteResult { return store.Create(ctx, key, body) }); result.Status != contract.WriteAcknowledged {
		t.Fatal("AWS fixture unavailable")
	}
	if len(otherOwned) != 0 && otherOwned[0] {
		otherKey := inventory.image.Prefix + "/zzz-not-yet-cleaned"
		otherBody := []byte("other acknowledged fixture")
		if result := inventory.write(ctx, otherKey, otherBody, "create", func() contract.WriteResult { return store.Create(ctx, otherKey, otherBody) }); result.Status != contract.WriteAcknowledged {
			t.Fatal("other fixture unavailable")
		}
	}
	inventory.stop()
	err := inventory.cleanup(ctx, store, func(ctx context.Context, key string, token contract.Token) error {
		if afterEffect {
			if err := testDelete(store)(ctx, key, token); err != nil {
				t.Fatal(err)
			}
		}
		return inventoryControlledTransportError{}
	})
	if err == nil || len(inventory.image.CleanupAttempts) != 1 {
		t.Fatal("AWS original uncertainty unavailable", err)
	}
	return inventory, store, key, body
}

// full_only: false
func TestAWSGrantedCleanupSettlesPresentOrMissingFixture(t *testing.T) {
	for _, afterEffect := range []bool{false, true} {
		t.Run(map[bool]string{false: "present", true: "missing"}[afterEffect], func(t *testing.T) {
			inventory, store, key, _ := failedAWSCleanupInventory(t, afterEffect)
			original := *inventory.image.CleanupAttempts[0].Failure
			grant := controlledCleanupGrant(2)
			body, readErr := os.ReadFile(inventory.path)
			if readErr != nil {
				t.Fatal(readErr)
			}
			grant.InventorySHA256 = bodyDigest(body)
			var sends int
			remove := testDelete(store)
			err := inventory.recoverGrantedCleanup(context.Background(), store, func(ctx context.Context, key string, token contract.Token) error {
				sends++
				var durable inventoryImage
				if readPrivateJSON(inventory.path, &durable) != nil || len(durable.CleanupAttempts) != 2 || durable.CleanupAttempts[1].GrantRunID != grant.GrantRunID || durable.CleanupAttempts[1].State != "pending" {
					t.Fatal("AWS grant not durable before delete")
				}
				return remove(ctx, key, token)
			}, grant)
			expected := 1
			if afterEffect {
				expected = 0
			}
			if err != nil || sends != expected || inventory.image.Deleted[key] != len(inventory.image.Intents) || len(inventory.image.CleanupAttempts) != 2 {
				t.Fatal("AWS grant did not establish current absence", err, sends)
			}
			if !reflect.DeepEqual(original, *inventory.image.CleanupAttempts[0].Failure) || original.Effect != "unknown" {
				t.Fatal("original unknown attribution changed")
			}
			if count, err := inventory.image.unknownEffects(); err != nil || count != 0 {
				t.Fatal("AWS settled inventory unresolved", count, err)
			}
			if inventory.recoverGrantedCleanup(context.Background(), store, remove, grant) == nil {
				t.Fatal("AWS grant reused")
			}
		})
	}
}

// full_only: false
func TestAWSGrantedCleanupConsumesGrantBeforeReadAndAfterReadFailure(t *testing.T) {
	for _, outcome := range []string{"transport", "budget", "mismatched_body", "mismatched_length", "mismatched_token"} {
		t.Run(outcome, func(t *testing.T) {
			inventory, store, key, _ := failedAWSCleanupInventory(t, false)
			grant := awsInventoryGrant(t, inventory)
			original := *inventory.image.CleanupAttempts[0].Failure
			readChecked := false
			store.readHook = func(_ string, result contract.ReadResult) contract.ReadResult {
				var durable inventoryImage
				if readPrivateJSON(inventory.path, &durable) != nil || len(durable.CleanupAttempts) != 2 || durable.CleanupAttempts[1].State != "pending" || durable.CleanupAttempts[1].GrantRunID != grant.GrantRunID {
					t.Fatal("grant was not durable before first read")
				}
				readChecked = true
				switch outcome {
				case "transport":
					return contract.ReadResult{Status: contract.ReadUnavailable, Reason: contract.ReasonTransport}
				case "budget":
					return contract.ReadResult{Status: contract.ReadUnavailable, Reason: contract.ReasonLimit}
				case "mismatched_body":
					result.Body = append([]byte(nil), result.Body...)
					result.Body[0] ^= 1
				case "mismatched_length":
					result.Body = result.Body[:len(result.Body)-1]
				case "mismatched_token":
					result.Token.Value = `"another-current-etag"`
				}
				return result
			}
			sends := 0
			remove := func(context.Context, string, contract.Token) error { sends++; return nil }
			if err := inventory.recoverGrantedCleanup(context.Background(), store, remove, grant); err == nil || sends != 0 || !readChecked {
				t.Fatal("failed read sent delete or did not consume grant", err, sends)
			}
			if len(inventory.image.CleanupAttempts) != 2 || inventory.image.CleanupAttempts[1].State != "failed" || inventory.image.CleanupAttempts[1].Failure.Effect != "no_send" || !reflect.DeepEqual(original, *inventory.image.CleanupAttempts[0].Failure) {
				t.Fatal("read failure lost grant or original uncertainty")
			}
			store.readHook = nil
			next := awsInventoryGrant(t, inventory)
			next.GrantRunID = strings.Repeat("d", 32)
			if inventory.recoverGrantedCleanup(context.Background(), store, remove, next) == nil || sends != 0 {
				t.Fatal("failed recovery received another grant")
			}
			if count, err := inventory.image.unknownEffects(); err != nil || count != 1 {
				t.Fatal("read failure changed unknown effect attribution", count, err)
			}
			if _, ok := store.objects[key]; !ok {
				t.Fatal("failed read removed owned object")
			}
		})
	}
}

// full_only: false
func TestAWSGrantedCleanupRefusesUnqualifiedInventoryWithoutReads(t *testing.T) {
	for _, outcome := range []string{"snapshot", "unknown_create", "pending_create", "unjoined", "pending_delete", "permanent_failure", "changed_target", "changed_digest", "changed_length", "changed_condition", "wrong_prefix", "exhausted_ordinal", "bad_grant"} {
		t.Run(outcome, func(t *testing.T) {
			inventory, store, _, _ := failedAWSCleanupInventory(t, false)
			grant := awsInventoryGrant(t, inventory)
			switch outcome {
			case "snapshot":
				inventory.image.Binding += "-changed"
			case "unknown_create":
				inventory.image.Intents[0].State = "unknown"
			case "pending_create":
				inventory.image.Intents[0].State = "pending"
			case "unjoined":
				inventory.stopped = false
			case "pending_delete":
				inventory.image.CleanupAttempts[0].State = "pending"
				inventory.image.CleanupAttempts[0].Failure = nil
			case "permanent_failure":
				inventory.image.CleanupAttempts[0].Failure.Cause = "access_refused"
			case "changed_target":
				inventory.image.CleanupAttempts[0].Key += "-changed"
			case "changed_digest":
				inventory.image.CleanupAttempts[0].Digest = strings.Repeat("d", 64)
			case "changed_length":
				inventory.image.CleanupAttempts[0].Bytes++
			case "changed_condition":
				inventory.image.CleanupAttempts[0].Token = contract.Token{Family: contract.GCP, Value: "1"}
			case "wrong_prefix":
				store.desc.Prefix += "-changed"
			case "exhausted_ordinal":
				grant.Ordinal = 3
			case "bad_grant":
				grant.GrantLimitsSHA256 = "bad"
			}
			if err := inventory.save(); err != nil {
				t.Fatal(err)
			}
			if outcome != "snapshot" {
				grant.InventorySHA256 = awsInventoryGrant(t, inventory).InventorySHA256
			}
			reads, sends := store.reads, 0
			if err := inventory.recoverGrantedCleanup(context.Background(), store, func(context.Context, string, contract.Token) error { sends++; return nil }, grant); err == nil || sends != 0 || store.reads != reads {
				t.Fatal("unqualified inventory obtained effects", outcome, err, sends)
			}
			if len(inventory.image.CleanupAttempts) != 1 {
				t.Fatal("refused inventory mutated attempt history")
			}
		})
	}
}

// full_only: false
func TestAWSGrantedCleanupFailureNeverAllowsAnotherDelete(t *testing.T) {
	for _, outcome := range []string{"unknown_delete", "post_delete_read", "failed_persistence"} {
		t.Run(outcome, func(t *testing.T) {
			inventory, store, key, _ := failedAWSCleanupInventory(t, false)
			grant := awsInventoryGrant(t, inventory)
			original := *inventory.image.CleanupAttempts[0].Failure
			sends := 0
			remove := testDelete(store)
			if outcome == "failed_persistence" {
				store.readHook = func(_ string, _ contract.ReadResult) contract.ReadResult {
					if os.Rename(inventory.path, inventory.path+".retained") != nil || os.Mkdir(inventory.path, 0700) != nil {
						t.Fatal("controlled persistence failure unavailable")
					}
					return contract.ReadResult{Status: contract.ReadUnavailable, Reason: contract.ReasonLimit}
				}
			}
			err := inventory.recoverGrantedCleanup(context.Background(), store, func(ctx context.Context, key string, token contract.Token) error {
				sends++
				if outcome == "unknown_delete" {
					return inventoryControlledTransportError{}
				}
				if err := remove(ctx, key, token); err != nil {
					return err
				}
				store.readHook = func(string, contract.ReadResult) contract.ReadResult {
					return contract.ReadResult{Status: contract.ReadUnavailable, Reason: contract.ReasonLimit}
				}
				return nil
			}, grant)
			if err == nil || !reflect.DeepEqual(original, *inventory.image.CleanupAttempts[0].Failure) {
				t.Fatal("failed recovery lost uncertainty", err)
			}
			expected := 1
			if outcome == "failed_persistence" {
				expected = 0
			}
			if sends != expected || len(inventory.image.CleanupAttempts) != 2 {
				t.Fatal("recovery issued wrong number of deletes", sends)
			}
			if outcome == "failed_persistence" {
				var durable inventoryImage
				if readPrivateJSON(inventory.path+".retained", &durable) != nil || durable.CleanupAttempts[1].GrantRunID != grant.GrantRunID || durable.CleanupAttempts[1].State != "pending" {
					t.Fatal("persistence failure lost the consumed grant")
				}
			}
			store.readHook = nil
			if inventory.recoverGrantedCleanup(context.Background(), store, func(context.Context, string, contract.Token) error { sends++; return nil }, grant) == nil || sends != expected {
				t.Fatal("failed recovery repeated delete")
			}
			if outcome == "unknown_delete" {
				if _, ok := store.objects[key]; !ok {
					t.Fatal("controlled unknown delete altered object")
				}
			}
		})
	}
}

// full_only: false
func TestAWSGrantedCleanupFinishesOtherAcknowledgedObjectsOnce(t *testing.T) {
	inventory, store, key, _ := failedAWSCleanupInventory(t, false, true)
	original := *inventory.image.CleanupAttempts[0].Failure
	grant := awsInventoryGrant(t, inventory)
	deletes := map[string]int{}
	otherKey := inventory.image.Prefix + "/zzz-not-yet-cleaned"
	expected := make(map[string]stored)
	for k, v := range store.objects {
		if k != key && k != otherKey {
			expected[k] = v
		}
	}
	remove := testDelete(store)
	send := func(ctx context.Context, key string, token contract.Token) error {
		deletes[key]++
		return remove(ctx, key, token)
	}
	if err := inventory.recoverGrantedCleanup(context.Background(), store, send, grant); err != nil {
		t.Fatal("eligible target refused other acknowledged objects", err)
	}
	if err := inventory.cleanup(context.Background(), store, send); err != nil {
		t.Fatal("other acknowledged objects unresolved", err)
	}
	if len(deletes) != 2 || deletes[key] != 1 || deletes[otherKey] != 1 || !reflect.DeepEqual(store.objects, expected) || len(inventory.image.CleanupAttempts) != 3 {
		t.Fatal("cleanup repeated a delete or left proved owned objects", deletes)
	}
	attempts := inventory.image.CleanupAttempts
	if attempts[1].Ordinal != 2 || attempts[1].Recovery != "aws_retired_fixture_grant" || attempts[2].Ordinal != 1 || attempts[2].Recovery != "" || !reflect.DeepEqual(original, *attempts[0].Failure) {
		t.Fatal("ordinary cleanup acquired replay authority or changed old uncertainty")
	}
	if count, err := inventory.image.unknownEffects(); err != nil || count != 0 {
		t.Fatal("multi-key cleanup unresolved", count, err)
	}
}
