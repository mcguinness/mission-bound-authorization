package kernel

import (
	"errors"
	"testing"
)

func TestPolicyCatalogSelection(t *testing.T) {
	key := policyKey{subject: "alice", client: "worker", purpose: "billing"}
	pin := policyPin{id: "billing", version: "1"}
	read := pairWire(pairBilling, `"read"`)
	wide := pairWire(pairBilling, `"read","write"`)
	binding := policyBinding{key: key, pin: pin, host: resourceTestHost(), ceiling: ceilingSet{policyJSON(read)}, mode: identityOnly}
	native := binding
	native.pin.version = "2"
	native.key.purpose = "billing-delegated"
	native.mode = nativeNarrowing
	catalog, err := newPolicyCatalog(binding, native)
	if err != nil {
		t.Fatal(err)
	}
	binding.ceiling[0] = policyJSON(wide)
	ctx := t.Context()
	targets := []string{pairBilling}
	before, beforeErr := catalog.derive(ctx, key, pin, targets, proposalSet{submittedJSON(read)})
	changed, err := newPolicyCatalog(binding)
	if err != nil {
		t.Fatal(err)
	}
	after, afterErr := changed.derive(ctx, key, pin, targets, proposalSet{submittedJSON(wide)})
	if beforeErr != nil || afterErr != nil || before.revision == "" || after.revision == "" || !catalog.current(key, before) || changed.current(key, before) {
		t.Fatalf("want distinct revisions: %q, %v and %q, %v", before.revision, beforeErr, after.revision, afterErr)
	}
	for _, tc := range []struct {
		name      string
		key       policyKey
		pin       policyPin
		proposal  string
		wantEntry bool
	}{
		{"missing subject", policyKey{subject: "bob", client: key.client, purpose: key.purpose}, pin, read, false},
		{"missing purpose", policyKey{subject: key.subject, client: key.client}, pin, read, false},
		{"missing client", policyKey{subject: key.subject, client: "other", purpose: key.purpose}, pin, read, false},
		{"wrong ID", key, policyPin{id: "other", version: pin.version}, read, false},
		{"wrong version cannot rebind", key, native.pin, wide, false},
		{"identity refuses narrowing", key, pin, wide, false},
		{"identity uses snapshot", key, pin, read, true},
		{"native uses snapshot", native.key, native.pin, wide, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := catalog.derive(ctx, tc.key, tc.pin, targets, proposalSet{submittedJSON(tc.proposal)})
			if tc.wantEntry {
				if err != nil || got.pin != tc.pin || len(got.entries) != 1 || got.entries[0].originalJSON != read {
					t.Fatalf("want pinned read candidate, got %#v, %v", got, err)
				}
			} else if err == nil || got.pin != (policyPin{}) || got.entries != nil {
				t.Fatalf("want refusal without results, got %#v, %v", got, err)
			}
		})
	}
	binding.mode = nativeNarrowing
	declared, err := newPolicyCatalog(binding)
	mapped, mappingErr := declared.derive(ctx, key, pin, targets, nil)
	if err != nil || mappingErr != nil || declared.current(key, after) || len(mapped.entries) != 1 || mapped.entries[0].originalJSON != wide {
		t.Fatalf("mapping or declaration revision: %#v, %v, %v", mapped, err, mappingErr)
	}
	badMode := binding
	badMode.mode = narrowingMode(255)
	rebound := native
	rebound.pin = pin
	absent := binding
	absent.ceiling = nil
	for _, bindings := range [][]policyBinding{{absent}, {badMode}, {binding, binding}, {binding, rebound}} {
		if _, err := newPolicyCatalog(bindings...); err == nil {
			t.Fatalf("accepted invalid or conflicting bindings: %#v", bindings)
		}
	}
}

func TestPolicyCatalogAggregateBudget(t *testing.T) {
	key := policyKey{subject: "alice", client: "worker", purpose: "inspect"}
	pin := policyPin{id: "inspection", version: "1"}
	billing := pairWire(pairBilling, `"read"`)
	repo := pairWire(pairRepo, `"read"`)
	ceiling := make(ceilingSet, 33)
	for i := range ceiling {
		ceiling[i] = policyJSON(billing)
	}
	ceiling[len(ceiling)-1] = policyJSON(repo)
	binding := policyBinding{key: key, pin: pin, host: resourceTestHost(), ceiling: ceiling, mode: nativeNarrowing}
	catalog, err := newPolicyCatalog(binding)
	if err != nil {
		t.Fatal(err)
	}
	targets := []string{pairBilling, pairRepo}
	proposed := proposalSet{submittedJSON(billing), submittedJSON(repo)}
	binding.ceiling = ceiling[1:]
	atLimit, err := newPolicyCatalog(binding)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := atLimit.derive(t.Context(), key, pin, targets, proposed); err != nil || len(got.entries) != 32 {
		t.Fatalf("want 32 candidates at aggregate limit, got %d, %v", len(got.entries), err)
	}
	got, err := catalog.derive(t.Context(), key, pin, targets, proposed)
	if !errors.Is(err, errPairEvaluation) || got.pin != (policyPin{}) || got.entries != nil {
		t.Fatalf("want aggregate budget refusal without results, got %#v, %v", got, err)
	}
}
