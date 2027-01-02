package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"strings"
)

type Case struct {
	ID, Name, Reason, Refusal             string
	Proposal, Policy, Candidates, Missing []string
}

// Decode only reviewed expressions in the Go table. Unknown expressions
// require review, even if a general Go evaluator could execute them.
func cases(src Source) ([]Case, error) {
	reasons := map[string]string{
		"east":            "East fits both bounds. West passes intake, but the ceiling has no matching resource.",
		"narrow actions":  "The ceiling also allows read. Only inspect overlaps the east proposal. West has no matching policy entry.",
		"west":            "Only west fits both bounds. The ceiling has no east entry.",
		"both":            "Both regions qualify. The helper visits Intent targets in east, west order even though the ceiling lists west first.",
		"same candidate":  "The caller proposes only east. The helper skips west because a nonempty proposal cannot fall back to policy.",
		"omitted":         "The caller omits the proposal. Configured mapping pairs the east policy entry with itself. No policy entry covers west.",
		"empty":           "The caller sends an explicit empty array. Configured mapping pairs east with itself. No policy entry covers west.",
		"no fallback":     "The east proposal cannot intersect a west ceiling. West was never proposed, so the helper skips it. No fallback is allowed.",
		"disjoint action": "East requests inspect, but policy permits only read. West has no matching resource. Neither pair produces a candidate.",
		"empty ceiling":   "No proposal was supplied and the mapping has no policy entries. Neither target reaches pair derivation.",
	}
	values := map[string][]string{
		"both": {"East inspect", "West inspect"}, "onlyEast": {"East inspect"},
		"east": {"East inspect"}, "west": {"West inspect"},
		"[]string{westInspect, eastInspect}": {"West inspect", "East inspect"},
		"[]string{eastInspect, westInspect}": {"East inspect", "West inspect"},
		"[]string{westURI}":                  {"West"}, "[]string{eastURI}": {"East"},
		"nil": nil, `[]byte("[]")`: {}, "[]string{}": {},
		`[]string{strings.Replace(eastInspect, "inspect", "read", 1)}`:                     {"East read"},
		"[]string{strings.Replace(eastInspect, `\"inspect\"`, `\"read\",\"inspect\"`, 1)}": {"East read + inspect"},
	}
	code := "package kernel_test\n" + src.Code
	fs := token.NewFileSet()
	f, err := parser.ParseFile(fs, src.Path, code, 0)
	if err != nil {
		return nil, err
	}
	var rows []ast.Expr
	ast.Inspect(f, func(n ast.Node) bool {
		loop, ok := n.(*ast.RangeStmt)
		if !ok {
			return true
		}
		if lit, ok := loop.X.(*ast.CompositeLit); ok {
			rows = append(rows, lit.Elts...)
		}
		return true
	})
	var out []Case
	for _, row := range rows {
		lit, ok := row.(*ast.CompositeLit)
		if !ok || len(lit.Elts) != 6 {
			return nil, fmt.Errorf("review regional table shape")
		}
		var raw []string
		for _, e := range lit.Elts {
			raw = append(raw, code[fs.Position(e.Pos()).Offset:fs.Position(e.End()).Offset])
		}
		name, err := strconv.Unquote(raw[0])
		if err != nil || reasons[name] == "" {
			return nil, fmt.Errorf("unknown or repeated case %s", raw[0])
		}
		c := Case{ID: strings.ReplaceAll(name, " ", "_"), Name: name, Reason: reasons[name]}
		delete(reasons, name)
		for i, dest := range []*[]string{&c.Proposal, &c.Policy, &c.Candidates, &c.Missing} {
			v, ok := values[raw[i+1]]
			if !ok {
				return nil, fmt.Errorf("review %s expression %s", name, raw[i+1])
			}
			*dest = v
		}
		switch raw[5] {
		case "nil":
			if len(c.Candidates) == 0 {
				return nil, fmt.Errorf("no expected candidates for %s", name)
			}
		case "kernel.ErrRegionalNoOverlap", "kernel.ErrRegionalMappingDenied":
			c.Refusal = strings.TrimPrefix(raw[5], "kernel.")
			if c.Candidates != nil || c.Missing != nil {
				return nil, fmt.Errorf("partial refusal for %s", name)
			}
		default:
			return nil, fmt.Errorf("unknown refusal %s", raw[5])
		}
		out = append(out, c)
	}
	if len(reasons) != 0 {
		return nil, fmt.Errorf("missing regional cases %v", reasons)
	}
	return out, nil
}
