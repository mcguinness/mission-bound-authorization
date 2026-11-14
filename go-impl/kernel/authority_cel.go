package kernel

import (
	"context"
	"encoding/json"
	"fmt"
	"math/big"
	"strconv"
	"strings"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/types"
)

const authorityCELInputLimit = 64 << 10

// authorityCEL is a decision-only adapter for trusted host policy, not a loader.
// Limits bound bytes, nesting and interpreter cost, not process CPU or memory.
// Compilation, JSON/schema work and individual CEL builtins are not interruptible.
// ContextEval polls comprehensions; checks before/after evaluation cover other work.
type authorityCEL struct{ program cel.Program }

// Compile trusted host policy once and require a statically boolean result.
// Dynamic input members still need runtime checks; compilation is not admission.
func compileAuthorityCEL(source string) (authorityCEL, error) {
	if len(source) > 4096 {
		return authorityCEL{}, fmt.Errorf("authority policy too large")
	}
	env, err := cel.NewEnv(cel.Variable("input", cel.DynType), cel.ParserRecursionLimit(64))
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
	program, err := env.Program(ast, cel.CostLimit(10000), cel.InterruptCheckFrequency(1))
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
	input, err = authorityCELValue(input, 0)
	if err != nil {
		return false, fmt.Errorf("authority CEL input conversion: %w", err)
	}
	result, _, err := p.program.ContextEval(ctx, map[string]any{"input": input})
	if err != nil {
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

// Convert only the detached exact-number tree, never committed original bytes.
// Integers fitting int64 use CEL int; other values require exact binary64.
// Numeric tokens are bounded to 128 bytes and exponents to [-400,400] before
// rational parsing. This deliberately does not accept all schema-valid numbers.
// CEL arithmetic/literals still have CEL semantics, not arbitrary decimal math.
// Exact input preservation does not guarantee mixed int/double comparison fidelity.
// Integral JSON token 1.0 normalizes to CEL int, affecting division and overloads.
// These constraints preclude any production admission readiness claim.
func authorityCELValue(value any, depth int) (any, error) {
	if depth > 64 {
		return nil, fmt.Errorf("authority input nesting limit")
	}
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
	case []any:
		for i, item := range v {
			converted, err := authorityCELValue(item, depth+1)
			if err != nil {
				return nil, err
			}
			v[i] = converted
		}
	case map[string]any:
		for key, item := range v {
			converted, err := authorityCELValue(item, depth+1)
			if err != nil {
				return nil, err
			}
			v[key] = converted
		}
	}
	return value, nil
}
