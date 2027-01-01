package kernel

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"io"
	"slices"
	"strconv"
	"strings"

	"mission-bound-authorization/core"
)

// Trusted definitions name one set of independent positive permissions.
// Removing a member must never relax a requirement. Each role supplies
// a closed schema defining all permitted fields and literal values.
type permissionRules struct {
	targetField, setField        string
	proposal, ceiling, candidate authorityJSONSchema
}

func (r permissionRules) target(e authorityJSON) (string, error) {
	return entryTarget(e, r.targetField)
}

func entryTarget(e authorityJSON, field string) (string, error) {
	var fields map[string]jsontext.Value
	var target string
	if json.Unmarshal([]byte(e.originalJSON), &fields) != nil || json.Unmarshal(fields[field], &target) != nil || target == "" {
		return "", errPairInvalid
	}
	return target, nil
}

func (r permissionRules) validate(e authorityJSON, role authorityJSONSchema, target string) error {
	if r.targetField == "" || r.setField == "" || r.targetField == r.setField || r.setField == "type" || r.targetField == "type" {
		return errPairUnsupported
	}
	if actual, err := r.target(e); err != nil || actual != target {
		return errPairInvalid
	}
	if checkScopeNumbers(e) != nil || role.Validate(e.originalJSON) != nil {
		return errPairInvalid
	}
	_, err := r.split(e)
	return err
}

func checkScopeNumbers(e authorityJSON) error {
	// Scope comparison uses JCS. Accept only integer tokens in the exact
	// range of binary64, even inside nested objects. Reject negative zero.
	const maxSafeInteger = 1<<53 - 1
	d := jsontext.NewDecoder(strings.NewReader(e.originalJSON))
	for {
		tok, err := d.ReadToken()
		if err == io.EOF {
			break
		}
		if err != nil {
			return errPairInvalid
		}
		if tok.Kind() == '0' {
			n, err := strconv.ParseInt(tok.String(), 10, 64)
			if err != nil || n < -maxSafeInteger || n > maxSafeInteger || tok.String() == "-0" {
				return errPairInvalid
			}
		}
	}
	return nil
}

func (r permissionRules) validateProposal(p proposalEntry, target string) error {
	return r.validate(p.authorityJSON, r.proposal, target)
}

func (r permissionRules) validateCeiling(c ceilingEntry) (string, error) {
	target, err := r.target(c.authorityJSON)
	if err != nil {
		return "", err
	}
	return target, r.validate(c.authorityJSON, r.ceiling, target)
}

func (r permissionRules) validateCandidate(c candidateEntry, target string) error {
	return r.validate(c.authorityJSON, r.candidate, target)
}

type permissionScope struct {
	before, after, scope string
	values               []string
}

// Replace only the named top-level array. Preserve every other original
// token in the proposal, even when another field has an identical value.
func (r permissionRules) split(e authorityJSON) (permissionScope, error) {
	d := jsontext.NewDecoder(strings.NewReader(e.originalJSON))
	if _, err := d.ReadToken(); err != nil {
		return permissionScope{}, errPairInvalid
	}
	for d.PeekKind() == '"' {
		key, err := d.ReadToken()
		if err != nil {
			return permissionScope{}, errPairInvalid
		}
		name := key.String()
		raw, err := d.ReadValue()
		if err != nil {
			return permissionScope{}, errPairInvalid
		}
		if name != r.setField {
			continue
		}
		var v permissionScope
		if json.Unmarshal(raw, &v.values) != nil || len(v.values) == 0 || len(v.values) > 4 {
			return permissionScope{}, errPairInvalid
		}
		for i, s := range v.values {
			if !pairLiteral.MatchString(s) || slices.Contains(v.values[:i], s) {
				return permissionScope{}, errPairInvalid
			}
		}
		end := int(d.InputOffset())
		v.before, v.after = e.originalJSON[:end-len(raw)], e.originalJSON[end:]
		v.scope, err = core.CanonicalizeJSON(jsontext.Value(v.before + "[]" + v.after))
		return v, err
	}
	return permissionScope{}, errPairInvalid
}

func (r permissionRules) intersect(p proposalEntry, c ceilingEntry) (string, error) {
	a, err := r.split(p.authorityJSON)
	if err != nil {
		return "", err
	}
	b, err := r.split(c.authorityJSON)
	if err != nil || a.scope != b.scope {
		return "", err
	}
	var common []string
	for _, s := range a.values {
		if slices.Contains(b.values, s) {
			common = append(common, s)
		}
	}
	if len(common) == 0 {
		return "", nil
	}
	wire, err := json.Marshal(common)
	if err != nil {
		return "", err
	}
	return a.before + string(wire) + a.after, nil
}

func (r permissionRules) contains(bound authorityJSON, c candidateEntry) (bool, error) {
	a, err := r.split(bound)
	if err != nil {
		return false, err
	}
	b, err := r.split(c.authorityJSON)
	if err != nil || a.scope != b.scope {
		return false, err
	}
	for _, s := range b.values {
		if !slices.Contains(a.values, s) {
			return false, nil
		}
	}
	return true, nil
}
