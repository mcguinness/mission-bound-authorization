package kernel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"cel.dev/cel-go/ext"
	"cel.dev/cel-go/interpreter"
)

// Keep the versioned policy environment in both artifact identity preimages.
const authorityCELEngine = "cel-go-v0.32.0/lists-v4-range10000"

const authorityCELInputLimit = 64 << 10

// CELCostLimit bounds interpreter cost for each evaluation, not total record cost,
// CPU time or memory. The range builtin retains its independent size limit.
// Omit the constructor argument for 10,000; an explicit limit must be 1..100,000.
// The ceiling allows ten times the default work without permitting unbounded evaluation.
type CELCostLimit uint64

const defaultCELCostLimit CELCostLimit = 10_000
const maxCELCostLimit CELCostLimit = 100_000

// ErrCELBudgetExhausted identifies a failed evaluation, not a policy returning false.
var ErrCELBudgetExhausted = errors.New("CEL evaluation budget exhausted")

func resolveCELCostLimit(limits []CELCostLimit) (CELCostLimit, error) {
	if len(limits) == 0 {
		return defaultCELCostLimit, nil
	}
	if len(limits) != 1 || limits[0] == 0 || limits[0] > maxCELCostLimit {
		return 0, fmt.Errorf("expected one CEL cost limit in [1,%d]", maxCELCostLimit)
	}
	return limits[0], nil
}

func (limit CELCostLimit) engineIdentity() string {
	// The original engine pin already implied a 10,000-unit budget.
	if limit == 10_000 {
		return authorityCELEngine
	}
	return fmt.Sprintf("%s/cost%d", authorityCELEngine, limit)
}

// authorityCEL is a decision-only adapter for trusted host policy, not a loader.
// Limits bound bytes, nesting and interpreter cost, not process CPU or memory.
// Compilation, JSON/schema work and individual CEL builtins are not interruptible.
// ContextEval polls comprehensions; checks before/after evaluation cover other work.
type authorityCEL struct{ program cel.Program }

// Compile trusted host policy once and require a statically boolean result.
// Dynamic input members still need runtime checks; compilation is not admission.
func compileAuthorityCEL(source string) (authorityCEL, error) {
	return defaultCELCostLimit.compile(source)
}

func (limit CELCostLimit) compile(source string) (authorityCEL, error) {
	if len(source) > 4096 {
		return authorityCEL{}, fmt.Errorf("authority policy too large")
	}
	env, err := cel.NewEnv(cel.Variable("input", cel.DynType), cel.ParserRecursionLimit(64),
		ext.Lists(ext.ListsVersion(4), ext.ListsMaxRangeSize(10000)))
	if err != nil {
		return authorityCEL{}, fmt.Errorf("authority CEL environment: %w", err)
	}
	ast, issues := env.Compile(source)
	if issues.Err() != nil {
		return authorityCEL{}, fmt.Errorf("authority CEL compile: %w", issues.Err())
	}
	if ast.OutputType() != cel.BoolType {
		return authorityCEL{}, fmt.Errorf("authority policy must return bool")
	}
	program, err := env.Program(ast, cel.CostLimit(uint64(limit)), cel.InterruptCheckFrequency(1))
	if err != nil {
		return authorityCEL{}, fmt.Errorf("authority CEL program: %w", err)
	}
	return authorityCEL{program}, nil
}

func (p authorityCEL) Decide(ctx context.Context, original string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, fmt.Errorf("authority CEL context: %w", err)
	}
	if p.program == nil || len(original) > authorityCELInputLimit {
		return false, fmt.Errorf("uncompiled policy or oversized authority input")
	}
	// Strict admission is reused, but its rounded float64 tree is never policy input.
	input, err := decodeAuthoritySchemaJSON(original)
	if err != nil {
		return false, fmt.Errorf("authority CEL input parse: %w", err)
	}
	if err := authorityCELDepth(input, 0); err != nil {
		return false, fmt.Errorf("authority CEL input conversion: %w", err)
	}
	adapter := &authorityCELAdapter{}
	result, _, err := p.program.ContextEval(ctx, map[string]any{"input": func() ref.Val { return adapter.NativeToValue(input) }})
	// Containers and boolean operators can swallow CEL errors. Never swallow a
	// conversion failure, even when the resulting expression would otherwise allow.
	if adapter.err != nil {
		return false, fmt.Errorf("authority CEL input conversion: %w", adapter.err)
	}
	if err != nil {
		var stopped interpreter.EvalCancelledError
		if errors.As(err, &stopped) {
			switch stopped.Cause {
			case interpreter.CostLimitExceeded:
				return false, fmt.Errorf("%w: %w", ErrCELBudgetExhausted, err)
			case interpreter.ContextCancelled:
				if cause := ctx.Err(); cause != nil {
					return false, fmt.Errorf("authority CEL evaluate: %w: %w", cause, err)
				}
			}
		}
		return false, fmt.Errorf("authority CEL evaluate: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return false, fmt.Errorf("authority CEL context: %w", err)
	}
	// Never turn an error, unknown, null or undefined result into a denial/success.
	switch result {
	case types.True:
		return true, nil
	case types.False:
		return false, nil
	default:
		return false, fmt.Errorf("undefined authority policy result")
	}
}

// Each evaluation owns its adapter and sticky error, including nested containers.
// Unvisited numbers are opaque. Presence checks may convert values, and any
// attempted failed conversion denies even if CEL masks it with a later true.
// Return CEL containers rather than native maps/slices so qualifiers use this adapter.
type authorityCELAdapter struct{ err error }

func (a *authorityCELAdapter) NativeToValue(value any) ref.Val {
	switch v := value.(type) {
	case json.Number:
		converted, err := authorityCELValue(v)
		if err != nil {
			if a.err == nil {
				a.err = err
			}
			return types.NewErr("%s", err)
		}
		return types.DefaultTypeAdapter.NativeToValue(converted)
	case []any:
		return types.NewDynamicList(a, v)
	case map[string]any:
		return types.NewDynamicMap(a, v)
	default:
		return types.DefaultTypeAdapter.NativeToValue(value)
	}
}

func authorityCELDepth(value any, depth int) error {
	if depth > 64 {
		return fmt.Errorf("authority input nesting limit")
	}
	switch v := value.(type) {
	case []any:
		for _, item := range v {
			if err := authorityCELDepth(item, depth+1); err != nil {
				return err
			}
		}
	case map[string]any:
		for _, item := range v {
			if err := authorityCELDepth(item, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

// Convert only accessed numbers in the detached tree, never committed original bytes.
// Integers fitting int64 use CEL int; other values require exact binary64.
// Numeric tokens are bounded to 128 bytes and exponents to [-400,400] before
// rational parsing. This deliberately does not accept all schema-valid numbers.
// CEL arithmetic/literals still have CEL semantics, not arbitrary decimal math.
// Exact input preservation does not guarantee mixed int/double comparison fidelity.
// Integral JSON token 1.0 normalizes to CEL int, affecting division and overloads.
// These constraints require explicit opt-in, not general numeric compatibility.
func authorityCELValue(value any) (any, error) {
	switch v := value.(type) {
	case json.Number:
		s := string(v)
		if len(s) > 128 {
			return nil, fmt.Errorf("authority number token limit")
		}
		if i := strings.IndexAny(s, "eE"); i >= 0 {
			exponent, err := strconv.Atoi(s[i+1:])
			if err != nil || exponent < -400 || exponent > 400 {
				return nil, fmt.Errorf("authority number exponent limit")
			}
		}
		r, ok := new(big.Rat).SetString(s)
		if !ok {
			return nil, fmt.Errorf("invalid authority number")
		}
		if r.IsInt() && r.Num().IsInt64() {
			return r.Num().Int64(), nil
		}
		f, exact := r.Float64()
		if !exact {
			return nil, fmt.Errorf("authority number not exactly representable in CEL")
		}
		return f, nil
	}
	return value, nil
}
