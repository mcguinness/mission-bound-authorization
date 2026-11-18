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

func TestPaymentGateWholeRecordLimit(t *testing.T) {
	gate, err := NewPaymentRecordGateValidator()
	if err != nil {
		t.Fatal(err)
	}
	// Padding changes the wire size without changing the committed entries.
	data := encodeIntent(t, consistentRecord(t))
	data = append(data, strings.Repeat(" ", 65536-len(data))...)
	ctx := context.Background()
	if err := gate.ValidateJSON(ctx, data); err != nil {
		t.Fatalf("record at limit: %v", err)
	}
	data = append(data, ' ')
	if err := validateRecordJSON(data); err != nil {
		t.Fatalf("default applied a whole-record limit: %v", err)
	}
	for _, over := range [][]byte{data, append([]byte{'!'}, data[1:]...)} {
		if err := gate.ValidateJSON(ctx, over); err == nil || err.Error() != "payment record exceeds 65536 bytes" {
			t.Fatalf("expected size refusal before parsing, got %v", err)
		}
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := gate.ValidateJSON(canceled, data); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancellation before size refusal, got %v", err)
	}
}

func TestPaymentBudgetPins(t *testing.T) {
	pins := func(limits ...CELCostLimit) [2]authorityIdentity {
		t.Helper()
		a, err := newRecordAdmission([]recordModelConfig{paymentStoredConfig()}, limits...)
		if err != nil {
			t.Fatal(err)
		}
		roles := a.models[MissionResourceAccess].roles
		return [2]authorityIdentity{roles[0].identity, roles[1].identity}
	}
	defaults, explicit, small, larger := pins(), pins(50_000), pins(10_000), pins(50_001)
	for i := range defaults {
		if defaults[i] != explicit[i] || defaults[i] == small[i] || small[i] == larger[i] {
			t.Errorf("artifact %d pin does not identify effective cost limit", i)
		}
	}
}
