package kernel

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"math/big"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// Resources and the optional string-set scope are trusted host configuration,
// not inferred from authority JSON.
type resourcePairRules struct {
	targets [2]string
	set     pairStringSet
}

type pairStringSet struct {
	resource, action, key string
}

func (s pairStringSet) valid(targets [2]string) bool {
	// Host registration must not override existing constraint semantics.
	switch s.key {
	case "max_amount", "terminal_when", "requires_action_approval", "required_checks",
		"resource_issued_after", "resource_issued_before", "tenant", "time_window",
		"recipient_domain", "data_classification", "allowed_tools":
		return false
	}
	return s == (pairStringSet{}) || s.resource != "" && slices.Contains(targets[:], s.resource) &&
		pairLiteral.MatchString(s.action) && pairLiteral.MatchString(s.key)
}

// A missing value is unrestricted. A present value must be a nonempty set.
func pairStringIDs(raw jsontext.Value) ([]string, error) {
	if raw == nil {
		return nil, nil
	}
	var ids []string
	if json.Unmarshal(raw, &ids) != nil || len(ids) == 0 {
		return nil, errPairInvalid
	}
	seen := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		if _, duplicate := seen[id]; id == "" || duplicate {
			return nil, errPairInvalid
		}
		seen[id] = struct{}{}
	}
	return ids, nil
}

type resourcePairEntry struct {
	Type        string                    `json:"type"`
	Resource    string                    `json:"resource"`
	Actions     []string                  `json:"actions"`
	Constraints map[string]jsontext.Value `json:"constraints,omitzero"`
	Extra       map[string]jsontext.Value `json:",embed"`
}

var pairDecimal = regexp.MustCompile(`^[0-9]+(\.[0-9]{1,18})?$`)
var pairCurrency = regexp.MustCompile(`^[A-Z]{3}$`)
var errPairCurrencyConflict = fmt.Errorf("%w: amount currencies differ", errPairConflict)

// Keep the wire value for output. Parse only the comparison value, never a float.
func (e resourcePairEntry) amount() (*big.Rat, string, error) {
	raw, present := e.Constraints["max_amount"]
	if !present {
		return nil, "", nil
	}
	var cap AmountLimit
	if json.Unmarshal(raw, &cap, json.RejectUnknownMembers(true)) != nil ||
		!pairDecimal.MatchString(cap.Amount) || !pairCurrency.MatchString(cap.Currency) {
		return nil, "", errPairInvalid
	}
	value, ok := new(big.Rat).SetString(cap.Amount)
	if !ok {
		return nil, "", errPairInvalid
	}
	return value, cap.Currency, nil
}

var pairLiteral = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,64}$`)
var pairURI = regexp.MustCompile("^(?:[A-Za-z0-9._~:/?\\[\\]@!$&'()*+,;=-]|%[0-9A-Fa-f]{2})+$")

func validPairResource(raw string) bool {
	if len(raw) > pairLimit || !pairURI.MatchString(raw) {
		return false
	}
	u, err := url.Parse(raw)
	return err == nil && u.IsAbs() &&
		(u.Scheme != "http" && u.Scheme != "https" || u.User == nil && u.Hostname() != "")
}

// The regional proof permits literal actions only, not the broader private
// payment rules. Apply this boundary to both inputs and every output.
func regionalTarget(entry authorityJSON) (string, error) {
	var e resourcePairEntry
	if json.Unmarshal([]byte(entry.originalJSON), &e) != nil || e.Resource == "" {
		return "", errPairInvalid
	}
	if e.Constraints != nil || len(e.Extra) != 0 {
		return "", errPairUnsupported
	}
	return e.Resource, nil
}

func (r resourcePairRules) validateProposal(p proposalEntry, target string) error {
	if r.targets[0] == r.targets[1] || !validPairResource(r.targets[0]) || !validPairResource(r.targets[1]) {
		return fmt.Errorf("%w: missing or invalid resource configuration", errPairEvaluation)
	}
	if !r.set.valid(r.targets) {
		return fmt.Errorf("%w: invalid string-set configuration", errPairEvaluation)
	}
	return r.validate(p.authorityJSON, target)
}

func (r resourcePairRules) validateCeiling(c ceilingEntry) (string, error) {
	var e resourcePairEntry
	if json.Unmarshal([]byte(c.originalJSON), &e) != nil {
		return "", errPairInvalid
	}
	return e.Resource, r.validateEntry(e, "")
}

func (r resourcePairRules) validateCandidate(c candidateEntry, target string) error {
	return r.validate(c.authorityJSON, target)
}

func (r resourcePairRules) validate(entry authorityJSON, target string) error {
	var e resourcePairEntry
	if json.Unmarshal([]byte(entry.originalJSON), &e) != nil {
		return errPairInvalid
	}
	return r.validateEntry(e, target)
}

func (r resourcePairRules) validateEntry(e resourcePairEntry, target string) error {
	if e.Type != MissionResourceAccess ||
		!slices.Contains(r.targets[:], e.Resource) || e.Resource == "" ||
		target != "" && e.Resource != target || len(e.Actions) < 1 || len(e.Actions) > 4 {
		return fmt.Errorf("%w: invalid resource entry fields or target", errPairInvalid)
	}
	if _, _, err := e.amount(); err != nil {
		return err
	}
	unsupported := len(e.Extra) != 0
	for key, raw := range e.Constraints {
		switch {
		case key == "max_amount":
		case key == r.set.key && r.set.key != "" && e.Resource == r.set.resource &&
			len(e.Actions) == 1 && e.Actions[0] == r.set.action:
			if _, err := pairStringIDs(raw); err != nil {
				return err
			}
		default:
			unsupported = true
		}
	}
	if raw, ok := e.Extra["resource_match"]; ok {
		var mode string
		if json.Unmarshal(raw, &mode) != nil || mode != "exact" && mode != "prefix" ||
			mode == "prefix" && strings.Contains(e.Resource, "?") {
			return fmt.Errorf("%w: invalid resource_match", errPairInvalid)
		}
	}
	for i, a := range e.Actions {
		if slices.Contains(e.Actions[:i], a) {
			return fmt.Errorf("%w: duplicate action", errPairInvalid)
		}
		if !pairLiteral.MatchString(a) {
			base, family := strings.CutSuffix(a, ".*")
			if !family || !pairLiteral.MatchString(base) {
				return fmt.Errorf("%w: invalid action", errPairInvalid)
			}
			unsupported = true
		}
	}
	if unsupported {
		return errPairUnsupported
	}
	return nil
}

func (r resourcePairRules) intersect(p proposalEntry, c ceilingEntry) (string, error) {
	a, b, err := decodeResourcePair(p.authorityJSON, c.authorityJSON)
	if err != nil || a.Resource != b.Resource {
		return "", err
	}
	out := resourcePairEntry{Type: a.Type, Resource: a.Resource}
	for _, action := range a.Actions {
		if slices.Contains(b.Actions, action) {
			out.Actions = append(out.Actions, action)
		}
	}
	if len(out.Actions) == 0 {
		return "", nil
	}
	requested, unit, err := a.amount()
	if err != nil {
		return "", err
	}
	ceiling, policyUnit, err := b.amount()
	if err != nil {
		return "", err
	}
	if requested != nil && ceiling != nil && unit != policyUnit {
		return "", errPairCurrencyConflict
	}
	cap := a.Constraints["max_amount"]
	if requested == nil || ceiling != nil && requested.Cmp(ceiling) > 0 {
		cap = b.Constraints["max_amount"]
	}
	if cap != nil {
		out.Constraints = map[string]jsontext.Value{"max_amount": cap}
	}
	ids, err := intersectPairIDs(a.Constraints[r.set.key], b.Constraints[r.set.key])
	if err != nil || ids != nil && len(ids) == 0 {
		return "", err
	}
	if ids != nil {
		raw, err := json.Marshal(ids)
		if err != nil {
			return "", err
		}
		if out.Constraints == nil {
			out.Constraints = make(map[string]jsontext.Value, 1)
		}
		out.Constraints[r.set.key] = raw
	}
	raw, err := json.Marshal(out, json.Deterministic(true))
	return string(raw), err
}

func intersectPairIDs(a, b jsontext.Value) ([]string, error) {
	x, err := pairStringIDs(a)
	if err != nil {
		return nil, err
	}
	y, err := pairStringIDs(b)
	if err != nil || x == nil {
		return y, err
	}
	if y == nil {
		return x, nil
	}
	return slices.DeleteFunc(x, func(id string) bool { return !slices.Contains(y, id) }), nil
}

func (r resourcePairRules) contains(ref authorityJSON, candidate candidateEntry) (bool, error) {
	a, b, err := decodeResourcePair(ref, candidate.authorityJSON)
	if err != nil || a.Type != b.Type || a.Resource != b.Resource {
		return false, err
	}
	for _, action := range b.Actions {
		if !slices.Contains(a.Actions, action) {
			return false, nil
		}
	}
	ids, err := pairStringIDs(a.Constraints[r.set.key])
	if err != nil {
		return false, err
	}
	if ids != nil {
		candidateIDs, err := pairStringIDs(b.Constraints[r.set.key])
		if err != nil || candidateIDs == nil {
			return false, err
		}
		for _, id := range candidateIDs {
			if !slices.Contains(ids, id) {
				return false, nil
			}
		}
	}
	bound, unit, err := a.amount()
	if err != nil || bound == nil {
		return err == nil, err
	}
	amount, candidateUnit, err := b.amount()
	if err != nil {
		return false, err
	}
	return amount != nil && candidateUnit == unit && amount.Cmp(bound) <= 0, nil
}

func decodeResourcePair(a, b authorityJSON) (x, y resourcePairEntry, err error) {
	if err = json.Unmarshal([]byte(a.originalJSON), &x); err == nil {
		err = json.Unmarshal([]byte(b.originalJSON), &y)
	}
	return x, y, err
}
