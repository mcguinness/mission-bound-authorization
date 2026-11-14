package kernel

import (
	"context"
	"errors"
	"strings"
	"testing"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/types"
)

func TestAuthorityCEL(t *testing.T) {
	for _, source := range []string{"", "input", "null", "1", "[]", "unknown", "true +", strings.Repeat(" ", 4097)} {
		if _, err := compileAuthorityCEL(source); err == nil {
			t.Fatalf("compiled non-boolean/invalid policy %q", source)
		}
	}
	for _, tc := range []struct {
		policy, input string
		want, bad     bool
	}{
		{`input.n == 9007199254740993`, `{"n":9007199254740993}`, true, false},
		{`input.n == 9007199254740992`, `{"n":9007199254740993}`, false, false},
		// Characterized limitations: mixed comparisons round int to double.
		// Integral JSON token 1.0 becomes CEL int, affecting division and overloads.
		{`input == 9007199254740992.0`, `9007199254740993`, true, false},
		{`input == 9223372036854775808.0`, `9223372036854775807`, true, false},
		{`input / 2 == 0`, `1.0`, true, false},
		{`input + 0.5 == 1.5`, `1.0`, false, true},
		{`input == 0.5`, `0.50`, true, false},
		{`input == 1`, `1e0`, true, false},
		{`input == 18446744073709551616.0`, `18446744073709551616`, true, false},
		{`input.d == "001.20" && input.a == [2,1,2] && input.z == null && !has(input.missing)`, ` {"d":"001.20","a":[2,1,2],"z":null} `, true, false},
		{`input.missing == true`, `{}`, false, true},
		{`bool(input)`, `null`, false, true},
		{`input / 0 == 1`, `1`, false, true},
		{`true`, `0.1`, false, true},
		{`true`, `0.50000000000000001`, false, true},
		{`input == -9223372036854775808`, `-9223372036854775808`, true, false},
		{`input == 9223372036854775807`, `9223372036854775807.0`, true, false},
		{`true`, `1e-400`, false, true},
		{`true`, `1e-999999999`, false, true},
		{`true`, `9223372036854775809`, false, true},
		{`true`, `{"nested":[0.1]}`, false, true},
		{`true`, `{"x":1,"x":2}`, false, true},
		{`true`, `[] true`, false, true},
		{`true`, `"\ud800"`, false, true},
		{`true`, strings.Repeat(" ", authorityCELInputLimit+1), false, true},
		{`true`, strings.Repeat("[", 66) + "0" + strings.Repeat("]", 66), false, true},
		{`true`, "0." + strings.Repeat("0", 128), false, true},
	} {
		t.Run(tc.input, func(t *testing.T) {
			p, err := compileAuthorityCEL(tc.policy)
			if err != nil {
				t.Fatal(err)
			}
			got, err := p.Decide(context.Background(), tc.input)
			if got != tc.want || (err != nil) != tc.bad {
				t.Fatalf("got %v, error %v", got, err)
			}
		})
	}
}

// Cancel when CEL first asks for its interrupt channel, after adapter preflight.
// This avoids timing races and proves interpreter polling, not a pre-cancel check.
type celCancelContext struct {
	context.Context
	cancel context.CancelFunc
}

func (c celCancelContext) Done() <-chan struct{} {
	c.cancel()
	return c.Context.Done()
}

func TestAuthorityCELLimitsAndContext(t *testing.T) {
	p, err := compileAuthorityCEL(`input.all(x, input.all(y, x == y))`)
	if err != nil {
		t.Fatal(err)
	}
	input := "[" + strings.Repeat("1,", 199) + "1]"
	if result, err := p.Decide(context.Background(), input); err == nil || result || !strings.Contains(err.Error(), "cost limit") {
		t.Fatalf("cost exhaustion: %v %v", result, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if result, err := p.Decide(celCancelContext{ctx, cancel}, input); err == nil || result || !strings.Contains(err.Error(), "interrupted") {
		t.Fatalf("active cancellation: %v %v", result, err)
	}
	m := testAuthorityModel("")
	m.decision = p
	active, stop := context.WithCancel(context.Background())
	defer stop()
	allow, output, err := m.evaluate(celCancelContext{active, stop}, m.identity, authorityDecide, input)
	if err == nil || !strings.Contains(err.Error(), "interrupted") || allow || output != (authorityJSON{}) {
		t.Fatalf("seam lost context: %v %+v %v", allow, output, err)
	}
	allow, output, err = m.evaluate(ctx, m.identity, authorityDecide, input)
	if !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "authority model context") || allow || output != (authorityJSON{}) {
		t.Fatalf("pre-cancelled seam: %v %+v %v", allow, output, err)
	}
	if result, err := p.Decide(ctx, input); !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "authority CEL context") || result {
		t.Fatalf("pre-cancelled adapter: %v %v", result, err)
	}
	if result, err := (authorityCEL{}).Decide(context.Background(), `{}`); err == nil || result {
		t.Fatal("zero adapter accepted")
	}
}

func TestAuthorityCELUnknownAndOriginal(t *testing.T) {
	// A real partial-evaluation program produces Unknown. Production compilation
	// installs no partial activation, but the adapter must still refuse this value.
	env, err := cel.NewEnv(cel.Variable("absent", cel.BoolType))
	if err != nil {
		t.Fatal(err)
	}
	ast, issues := env.Compile("absent")
	if issues.Err() != nil {
		t.Fatal(issues.Err())
	}
	vars, err := cel.PartialVars(map[string]any{}, cel.AttributePattern("absent"))
	if err != nil {
		t.Fatal(err)
	}
	program, err := env.Program(ast, cel.EvalOptions(cel.OptPartialEval), cel.Globals(vars))
	if err != nil {
		t.Fatal(err)
	}
	value, _, err := program.ContextEval(context.Background(), map[string]any{})
	if err != nil || !types.IsUnknown(value) {
		t.Fatalf("expected real unknown: %v %v", value, err)
	}
	if result, err := (authorityCEL{program}).Decide(context.Background(), `{}`); err == nil || result {
		t.Fatalf("unknown accepted: %v %v", result, err)
	}
	for _, original := range []string{` {"n":9007199254740993,"d":"001.20"} `, `{"n":0.1}`} {
		owned, err := parseAuthorityJSON(original)
		if err != nil {
			t.Fatal(err)
		}
		p, err := compileAuthorityCEL(`true`)
		if err != nil {
			t.Fatal(err)
		}
		m := testAuthorityModel("")
		m.decision = p
		allow, output, err := m.evaluate(context.Background(), m.identity, authorityDecide, owned.originalJSON)
		if allow != !strings.Contains(original, "0.1") || (err != nil) == allow || output != (authorityJSON{}) {
			t.Fatalf("private seam: %v %+v %v", allow, output, err)
		}
		after, err := parseAuthorityJSON(original)
		if err != nil || owned != after || owned.originalJSON != original {
			t.Fatal("original or commitment changed")
		}
	}
}
