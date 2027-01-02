package kernel

import (
	"context"
	"strings"
	"testing"
)

func TestAuthorityCELLazyNumbers(t *testing.T) {
	const input = `{"n":0.1,"xs":[0.1],"m":{"n":0.1},"deep":[{"xs":[0.1]}]}`
	for _, source := range []string{
		`input.n == 0.1`, `input["n"] == "0.1"`,
		`input.xs[0] == 0.1`, `input.deep[0].xs[0] == 0.1`,
		`input["m"]["n"] == 0.1`,
		`input.xs == [0.1]`, `[0.1] == input.xs`,
		`input.m == {"n":0.1}`, `{"n":0.1} == input.m`,
		`input.xs == input.xs`, `input.m == input.m`,
		`0.1 in input.xs`, `!(0.1 in input.xs)`,
		`[0.1] in [input.xs]`, `input.xs in [[0.1]]`,
		`input.xs.all(x, x == 0.1)`, `input.xs.exists(x, x == 0.1)`,
		`input.xs.map(x, x)[0] == 0.1`,
		`input.m.all(k, input.m[k] == 0.1)`,
		`has(input.n)`, `"n" in input.m`,
		`input.n == 0.1 || true`, `input.n == 0.1 && false`,
		`(input.xs + [1.0])[0] == 0.1`,
	} {
		t.Run(source, func(t *testing.T) {
			p, err := compileAuthorityCEL(source)
			if err != nil {
				t.Fatal(err)
			}
			allow, err := p.Decide(context.Background(), input)
			if allow || err == nil || !strings.Contains(err.Error(), "input conversion") {
				t.Fatalf("conversion escaped: %v, %v", allow, err)
			}
		})
	}
	for _, source := range []string{
		`true`, `true || input.n == 0.1`, `!(false && input.n == 0.1)`,
		`true ? true : input.n == 0.1`,
		`size(input.xs) == 1`, `size(input.m) == 1`,
		`has(input.xs) && !has(input.missing)`, `input.m.all(k, k == "n")`,
	} {
		t.Run(source, func(t *testing.T) {
			p, err := compileAuthorityCEL(source)
			if err != nil {
				t.Fatal(err)
			}
			if allow, err := p.Decide(context.Background(), input); !allow || err != nil {
				t.Fatalf("unvisited number refused: %v, %v", allow, err)
			}
		})
	}
	for _, number := range []string{"0.1", "1e-400", "1e-999999999", "9223372036854775809", "0." + strings.Repeat("0", 128)} {
		p, err := compileAuthorityCEL(`input.good == 1`)
		if err != nil {
			t.Fatal(err)
		}
		if allow, err := p.Decide(context.Background(), `{"good":1,"unused":[{"n":`+number+`}]}`); !allow || err != nil {
			t.Fatalf("unused %s: %v, %v", number, allow, err)
		}
		p, err = compileAuthorityCEL(`true || input == 0`)
		if err != nil {
			t.Fatal(err)
		}
		if allow, err := p.Decide(context.Background(), number); !allow || err != nil {
			t.Fatalf("unused root %s: %v, %v", number, allow, err)
		}
		p, err = compileAuthorityCEL(`input.unused[0].n == 0 || true`)
		if err != nil {
			t.Fatal(err)
		}
		if allow, err := p.Decide(context.Background(), `{"unused":[{"n":`+number+`}]}`); allow || err == nil {
			t.Fatalf("accessed %s: %v, %v", number, allow, err)
		}
	}
}

func TestAuthorityCELLatchIsolation(t *testing.T) {
	p, err := compileAuthorityCEL(`input.xs == [1] || true`)
	if err != nil {
		t.Fatal(err)
	}
	check := func(t *testing.T) {
		t.Helper()
		for _, number := range []string{"0.1", "1", "1e-400", "1"} {
			allow, err := p.Decide(context.Background(), `{"xs":[`+number+`]}`)
			good := number == "1"
			if allow != good || (err == nil) != good {
				t.Errorf("%s: %v, %v", number, allow, err)
			}
		}
	}
	check(t)
	for i := 0; i < 32; i++ {
		t.Run("parallel", func(t *testing.T) { t.Parallel(); check(t) })
	}
}
