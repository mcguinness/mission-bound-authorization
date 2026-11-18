package kernel

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"strings"
	"testing"
)

func TestPaymentRecordAdmission(t *testing.T) {
	admission, err := newPaymentRecordAdmission()
	if err != nil {
		t.Fatal(err)
	}
	if paymentRecordSchema != grantArtifact(t, "payment", ".schema.json") || paymentRecordPolicy != grantArtifact(t, "payment", ".cel") {
		t.Fatal("production bundle drifted from the recorded-entry proof")
	}
	for _, tc := range []struct {
		name, stage string
		change      func(*MissionRecord)
		defaultOK   bool
	}{
		{"valid", "", func(*MissionRecord) {}, true},
		{"invalid_authority", "input schema", func(r *MissionRecord) { r.AuthoritySet[0].Actions = []string{""} }, false},
		{"approval_false", "", func(r *MissionRecord) { r.AuthoritySet[0].Constraints.RequiresActionApproval = new(false) }, true},
		{"delegation_zero", "", func(r *MissionRecord) { r.AuthoritySet[0].Delegation = &AuthorityDelegation{MaxDepth: 0} }, true},
		{"bindings_empty", "", func(r *MissionRecord) { r.AuthoritySet[0].CapabilitySources = new([]CapabilitySourceBinding{}) }, true},
		{"cel_deny", "artifact denied", func(r *MissionRecord) { r.AuthoritySet[0].Constraints.MaxAmount.Amount = "NaN" }, false},
		{"unused_opaque_number", "", func(r *MissionRecord) { r.AuthoritySet[0].Extensions = jsontext.Value(`{"unused":0.1}`) }, true},
		{"unused_large_tiny", "", func(r *MissionRecord) {
			r.AuthoritySet[0].Extensions = jsontext.Value(`{"unused":[{"large":1e300,"tiny":1e-300,"integer":9223372036854775809}]}`)
		}, true},
		{"typed_target_check", "outside Intent", func(r *MissionRecord) { r.AuthoritySet[0].Resource = "https://other.example.com" }, false},
		{"typed_proposal_check", "proposed_authority[0]", func(r *MissionRecord) {
			r.ProposedAuthority = new([]ProposedAuthorityEntry{{ResourceAccess: ResourceAccess{Type: MissionResourceAccess, Resource: r.Intent.TargetResources[0], Actions: []string{}}}})
		}, false},
		{"proposal_not_grant", "", func(r *MissionRecord) {
			p := r.AuthoritySet[0].ResourceAccess
			p.Constraints = &AuthorityConstraints{MaxAmount: &AmountLimit{"NaN", "usd"}}
			r.ProposedAuthority = new([]ProposedAuthorityEntry{{ResourceAccess: p}})
		}, true},
		{"second_entry_denied", "authority_set[1] artifact denied", func(r *MissionRecord) {
			p := r.AuthoritySet[0]
			p.Constraints = &AuthorityConstraints{MaxAmount: &AmountLimit{"NaN", "USD"}}
			r.AuthoritySet = append(r.AuthoritySet, p)
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := consistentRecord(t)
			r.AuthoritySet[0].Constraints = &AuthorityConstraints{MaxAmount: &AmountLimit{"0001.2300", "USD"}, Vendors: new([]string{"zeta", " Acme ", "zeta", "供应商"})}
			r.AuthoritySet[0].Extensions = jsontext.Value(`{"extension":{"nil":null,"empty":[],"ordered":[3,1,3],"number":0.5}}`)
			tc.change(&r)
			bindRecord(t, &r)
			data := encodeIntent(t, r)
			before := string(data)
			err := admission.validateJSON(context.Background(), data)
			if (err == nil) != (tc.stage == "") || err != nil && !strings.Contains(err.Error(), tc.stage) {
				t.Fatalf("admission = %v; want %q", err, tc.stage)
			}
			if err := validateRecordJSON(data); (err == nil) != tc.defaultOK {
				t.Fatalf("default contract changed: %v", err)
			}
			if string(data) != before {
				t.Fatal("admission mutated committed input")
			}
		})
	}
}

func TestPaymentRecordOriginalAndEarlyGates(t *testing.T) {
	a, err := newPaymentRecordAdmission()
	if err != nil {
		t.Fatal(err)
	}
	r := consistentRecord(t)
	r.AuthoritySet[0].Extensions = jsontext.Value(`{"unused":0.1,"nested":[{"large":1e300,"tiny":1e-300}],"model":"caller-cannot-select","pin":"caller-cannot-pin"}`)
	bindRecord(t, &r)
	data := []byte(strings.Replace(string(encodeIntent(t, r)), `"unused":0.1`, `"unused":1e-1`, 1))
	var raw struct {
		AuthoritySet []jsontext.Value `json:"authority_set"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	if err := validateRecordJSON(data); err != nil {
		t.Fatalf("default admission rejected opaque numbers: %v", err)
	}
	before, err := parseAuthorityJSON(string(raw.AuthoritySet[0]))
	if err != nil {
		t.Fatal(err)
	}
	policy, calls := a.model.decision, 0
	a.model.decision = decisionFake(func(ctx context.Context, original string) (bool, error) {
		calls++
		if original != string(raw.AuthoritySet[0]) || !strings.Contains(original, `1e-1`) {
			t.Fatalf("policy did not receive original entry: %s", original)
		}
		return policy.Decide(ctx, original)
	})
	if err := a.validateJSON(context.Background(), data); err != nil || calls != 1 {
		t.Fatalf("original input: %v, calls=%d", err, calls)
	}
	after, err := parseAuthorityJSON(string(raw.AuthoritySet[0]))
	if err != nil || before != after {
		t.Fatal("original/JCS commitment changed")
	}
	for _, tc := range []struct{ name, from, to, stage string }{
		{"extension_commitment", `1e-1`, `2e-1`, "mission-authority-set"},
		{"intent_commitment", r.IntentHash, "sha-256:bad", "mission-intent"},
		{"authority_commitment", r.AuthorityHash, "sha-256:bad", "mission-authority-set"},
		{"missing_wire_member", `"grant_id":null,`, "", "shape"},
		{"duplicate", `"id":`, `"id":"duplicate","id":`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if !strings.Contains(string(data), tc.from) {
				t.Fatal("fixture replacement missing")
			}
			bad := []byte(strings.ReplaceAll(string(data), tc.from, tc.to))
			if err := a.validateJSON(context.Background(), bad); err == nil || !strings.Contains(err.Error(), tc.stage) {
				t.Fatalf("early gate = %v; want %q", err, tc.stage)
			}
			if calls != 1 {
				t.Fatal("policy reached before wire/consistency checks")
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := a.validateJSON(ctx, data); !errors.Is(err, context.Canceled) {
		t.Fatalf("precancelled admission = %v; want context.Canceled", err)
	}
	t.Run("cancel_during_admission", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		calls := 0
		a.model.decision = decisionFake(func(ctx context.Context, original string) (bool, error) {
			calls++
			cancel()
			allow, err := policy.Decide(ctx, original)
			if allow || !errors.Is(err, context.Canceled) {
				t.Fatalf("cancelled CEL = %v, %v; want false, context.Canceled", allow, err)
			}
			return allow, err
		})
		err := a.validateJSON(ctx, data)
		if !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "authority_set[0] artifact: authority model policy: authority CEL context:") || calls != 1 {
			t.Fatalf("cancelled admission = %v, calls=%d; want wrapped context.Canceled, calls=1", err, calls)
		}
	})
	if err := a.validateJSON(context.Background(), []byte(strings.Repeat(" ", authorityCELInputLimit+1))); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("byte bound: %v", err)
	}
	if err := (paymentRecordAdmission{}).validateJSON(context.Background(), data); err == nil || !strings.Contains(err.Error(), "identity") {
		t.Fatalf("zero admission: %v", err)
	}
	// A real CEL runtime error, not a false result, must never fall back to typed admission.
	a.model.decision, err = compileAuthorityCEL(`input.missing == true`)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.validateJSON(context.Background(), data); err == nil || !strings.Contains(err.Error(), "authority CEL evaluate") {
		t.Fatalf("runtime error fallback: %v", err)
	}
	a.model.decision, err = compileAuthorityCEL(`input.unused == 0.1 || true`)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.validateJSON(context.Background(), data); err == nil || !strings.Contains(err.Error(), "input conversion") {
		t.Fatalf("accessed numeric error fallback: %v", err)
	}
}
