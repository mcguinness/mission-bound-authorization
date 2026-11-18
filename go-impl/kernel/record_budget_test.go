package kernel

import (
	"context"
	"errors"
	"strings"
	"testing"

	"cel.dev/cel-go/interpreter"
)

func TestPaymentValidatorBudget(t *testing.T) {
	r := consistentRecord(t)
	data := encodeIntent(t, r)
	r.AuthoritySet[0].Constraints = &AuthorityConstraints{MaxAmount: &AmountLimit{"NaN", "USD"}}
	bindRecord(t, &r)
	denied := encodeIntent(t, r)
	for name, construct := range map[string]func(...CELCostLimit) (RecordValidator, error){"stored": NewPaymentRecordValidator, "gate": NewPaymentRecordGateValidator} {
		t.Run(name, func(t *testing.T) {
			for _, invalid := range [][]CELCostLimit{{0}, {100_001}, {1, 2}} {
				if v, err := construct(invalid...); v != nil || err == nil {
					t.Fatalf("accepted %v", invalid)
				}
			}
			for _, limit := range [][]CELCostLimit{nil, {1}, {100_000}} {
				v, err := construct(limit...)
				if err != nil {
					t.Fatal(err)
				}
				err = v.ValidateJSON(context.Background(), data)
				if len(limit) > 0 && limit[0] == 1 {
					var cause interpreter.EvalCancelledError
					if !errors.Is(err, ErrCELBudgetExhausted) || !errors.As(err, &cause) || cause.Cause != interpreter.CostLimitExceeded {
						t.Fatalf("missing exhaustion cause: %v", err)
					}
					continue
				}
				if err != nil {
					t.Fatal(err)
				}
				err = v.ValidateJSON(context.Background(), denied)
				if err == nil || !strings.Contains(err.Error(), "artifact denied") || errors.Is(err, ErrCELBudgetExhausted) {
					t.Fatalf("semantic denial: %v", err)
				}
				ctx, cancel := context.WithCancel(context.Background())
				cancel()
				err = v.ValidateJSON(ctx, data)
				if !errors.Is(err, context.Canceled) || errors.Is(err, ErrCELBudgetExhausted) {
					t.Fatalf("context cancellation: %v", err)
				}
				err = v.ValidateJSON(context.Background(), []byte(`{`))
				if err == nil || errors.Is(err, ErrCELBudgetExhausted) {
					t.Fatalf("malformed input: %v", err)
				}
			}
		})
	}
}

func TestPaymentBudgetPins(t *testing.T) {
	pins := func(limits ...CELCostLimit) [3]authorityIdentity {
		t.Helper()
		a, err := newRecordAdmission([]recordModelConfig{paymentStoredCandidateConfig()}, limits...)
		if err != nil {
			t.Fatal(err)
		}
		gate, err := newPaymentRecordAdmission(limits...)
		if err != nil {
			t.Fatal(err)
		}
		roles := a.models[MissionResourceAccess].roles
		return [3]authorityIdentity{roles[0].identity, roles[1].identity, gate.model.identity}
	}
	defaults, explicit, small, larger := pins(), pins(10_000), pins(20_000), pins(20_001)
	for i := range defaults {
		if defaults[i] != explicit[i] || defaults[i] == small[i] || small[i] == larger[i] {
			t.Errorf("artifact %d pin does not identify effective cost limit", i)
		}
	}
}
