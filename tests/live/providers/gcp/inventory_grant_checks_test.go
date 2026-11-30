package core

import (
	"context"
	"testing"

	"enkv.sh/core/contract"
)

// full_only: false
func TestGrantedCleanupAfterAutomaticAttempts(t *testing.T) {
	inventory, store, key, _ := failedCleanupInventory(t, false)
	for _, ordinal := range []uint8{2, 3} {
		if err := inventory.recoverCleanup(context.Background(), store, func(context.Context, string, contract.Token) error {
			return inventoryControlledDeleteError{}
		}, 0, ordinal); err == nil {
			t.Fatal("controlled automatic attempt did not fail")
		}
	}
	grant := controlledCleanupGrant(4)
	var sends int
	remove := testDelete(store)
	err := inventory.recoverGrantedCleanup(context.Background(), store, func(ctx context.Context, gotKey string, token contract.Token) error {
		sends++
		if gotKey != key || token != inventory.image.CleanupAttempts[0].Token {
			t.Fatal("grant changed the exact delete target")
		}
		var durable inventoryImage
		if readPrivateJSON(inventory.path, &durable) != nil || len(durable.CleanupAttempts) != 4 ||
			durable.CleanupAttempts[3].State != "pending" || durable.CleanupAttempts[3].Recovery != "gcp_exact_generation_grant" ||
			durable.CleanupAttempts[3].GrantRunID != grant.GrantRunID || durable.CleanupAttempts[3].CaseSHA256 != grant.OriginalCaseReceiptSHA256 ||
			durable.CleanupAttempts[3].LimitsSHA256 != grant.GrantLimitsSHA256 {
			t.Fatal("explicit grant was not durable before delete")
		}
		return remove(ctx, gotKey, token)
	}, grant)
	if err != nil || sends != 1 || len(inventory.image.CleanupAttempts) != 4 || inventory.image.Deleted[key] != len(inventory.image.Intents) {
		t.Fatal("grant did not settle the exact target", err, sends)
	}
	for _, attempt := range inventory.image.CleanupAttempts {
		if attempt.State != "settled" {
			t.Fatal("attempt history was not settled")
		}
	}
	if count, err := inventory.image.unknownEffects(); err != nil || count != 0 {
		t.Fatal("grant left unknown effects", count, err)
	}
	if inventory.recoverGrantedCleanup(context.Background(), store, func(context.Context, string, contract.Token) error {
		sends++
		return nil
	}, grant) == nil || sends != 1 {
		t.Fatal("grant was reused")
	}
}

// full_only: false
func TestGrantedCleanupSettlesLostReplyWithoutDelete(t *testing.T) {
	inventory, store, key, _ := failedCleanupInventory(t, true)
	grant := controlledCleanupGrant(2)
	var sends int
	if err := inventory.recoverGrantedCleanup(context.Background(), store, func(context.Context, string, contract.Token) error {
		sends++
		return nil
	}, grant); err != nil || sends != 0 || len(inventory.image.CleanupAttempts) != 2 ||
		inventory.image.CleanupAttempts[1].State != "settled" || inventory.image.CleanupAttempts[1].GrantRunID != grant.GrantRunID ||
		inventory.image.Deleted[key] != len(inventory.image.Intents) {
		t.Fatal("qualified absence did not consume and record the grant", err, sends)
	}
	if count, err := inventory.image.unknownEffects(); err != nil || count != 0 {
		t.Fatal("qualified absence left unknown effects", count, err)
	}
}

// full_only: false
func TestGrantedCleanupRefusesChangedOrIncompleteProof(t *testing.T) {
	for _, mode := range []string{"changed_generation", "unknown_create", "wrong_ordinal", "bad_grant", "pending_attempt"} {
		t.Run(mode, func(t *testing.T) {
			inventory, store, key, body := failedCleanupInventory(t, false)
			grant := controlledCleanupGrant(2)
			switch mode {
			case "changed_generation":
				store.mu.Lock()
				store.put(key, body)
				store.mu.Unlock()
			case "unknown_create":
				inventory.image.Intents[0].State = "unknown"
				if err := inventory.save(); err != nil {
					t.Fatal(err)
				}
			case "wrong_ordinal":
				grant.Ordinal = 3
			case "bad_grant":
				grant.GrantLimitsSHA256 = "not-a-digest"
			case "pending_attempt":
				inventory.image.CleanupAttempts[0].State = "pending"
				inventory.image.CleanupAttempts[0].Failure = nil
				if err := inventory.save(); err != nil {
					t.Fatal(err)
				}
			}
			var sends int
			if inventory.recoverGrantedCleanup(context.Background(), store, func(context.Context, string, contract.Token) error {
				sends++
				return nil
			}, grant) == nil || sends != 0 {
				t.Fatal("unproved grant sent delete", mode, sends)
			}
		})
	}
}
