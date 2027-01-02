package kernel

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"mission-bound-authorization/core"
)

func intentObject(t *testing.T) map[string]any {
	t.Helper()
	var obj map[string]any
	if err := json.Unmarshal(encodeIntent(t, minimalIntent()), &obj); err != nil {
		t.Fatal(err)
	}
	return obj
}

// @spec mission#mission-intent
func TestMissionIntentContextPresenceAndCommitment(t *testing.T) {
	fields := []string{"purpose", "task_bounds", "success_criteria"}
	for mask := 0; mask < 8; mask++ {
		for _, empty := range []bool{false, true} {
			t.Run(fmt.Sprintf("presence=%03b/empty=%v", mask, empty), func(t *testing.T) {
				values := []any{"urn:acme:purpose:pay", []string{"Read only Q3 invoices", "No international payments"}, []string{"All Acme invoices reconciled"}}
				if empty {
					values = []any{"", []string{}, []string{}}
				}
				obj := intentObject(t)
				for i, name := range fields {
					if mask&(1<<i) != 0 {
						obj[name] = values[i]
					}
				}
				raw := encodeIntent(t, obj)
				got, err := parseMissionIntent(raw, intentNow, true)
				if err != nil {
					t.Fatal(err)
				}
				for i, present := range []bool{got.Purpose != nil, got.TaskBounds != nil, got.SuccessCriteria != nil} {
					if present != (mask&(1<<i) != 0) {
						t.Fatalf("%s presence lost: %#v", fields[i], got)
					}
				}
				if err := got.validateAt(intentNow, true); err != nil {
					t.Fatal(err)
				}
				again, err := parseMissionIntent(encodeIntent(t, got), intentNow, true)
				if err != nil || !reflect.DeepEqual(got, again) {
					t.Fatalf("roundtrip = %#v, %v; want %#v", again, err, got)
				}
				before, err := core.CanonicalizeJSON(jsontext.Value(raw))
				if err != nil {
					t.Fatal(err)
				}
				after, err := core.CanonicalizeJSON(got)
				if err != nil || before != after {
					t.Fatalf("canonical roundtrip = %q, %v; want %q", after, err, before)
				}
				hash, err := core.ComputeAnchor(core.TypeIntent, "https://as.example.com", jsontext.Value(raw))
				if err != nil {
					t.Fatal(err)
				}
				if ok, err := core.VerifyAnchor(hash, core.TypeIntent, "https://as.example.com", got); err != nil || !ok {
					t.Fatalf("commitment roundtrip = %v, %v", ok, err)
				}
				for i, name := range fields {
					// Even inserting an empty member changes the submitted task commitment.
					changed := intentObject(t)
					for k, v := range obj {
						changed[k] = v
					}
					if mask&(1<<i) != 0 {
						delete(changed, name)
					} else {
						changed[name] = values[i]
					}
					altered, err := parseMissionIntent(encodeIntent(t, changed), intentNow, true)
					if err != nil {
						t.Fatal(err)
					}
					if ok, err := core.VerifyAnchor(hash, core.TypeIntent, "https://as.example.com", altered); err != nil || ok {
						t.Fatalf("%s presence tamper = %v, %v; want false, nil", name, ok, err)
					}
				}
			})
		}
	}
}

func TestMissionIntentContextTypesAndBounds(t *testing.T) {
	for _, field := range []string{"purpose", "task_bounds", "success_criteria"} {
		t.Run(field, func(t *testing.T) {
			invalid := []any{nil, true, 7, map[string]any{}}
			if field == "purpose" {
				invalid = append(invalid, []any{}, []any{"x"})
			} else {
				invalid = append(invalid, "x", []any{nil}, []any{7}, []any{true}, []any{map[string]any{}}, []any{[]any{}})
			}
			for _, value := range invalid {
				obj := intentObject(t)
				obj[field] = value
				rejectIntent(t, encodeIntent(t, obj))
			}
			if field == "purpose" {
				return
			}
			for _, count := range []int{0, 1, 64, 65} {
				obj := intentObject(t)
				obj[field] = make([]string, count) // Empty strings are valid prose elements.
				_, err := parseMissionIntent(encodeIntent(t, obj), intentNow, true)
				if (err == nil) != (count <= 64) {
					t.Fatalf("array length %d: %v", count, err)
				}
			}
		})
	}
}

func TestMissionIntentProgrammaticContext(t *testing.T) {
	for _, field := range []string{"purpose", "task_bounds", "success_criteria"} {
		for _, text := range []string{"", "opaque key, not a URI", "😀 e\u0301", "<script>not executable</script>", strings.Repeat("x", 4097), "\xff", "\ufdd0", "\U0010ffff"} {
			m := minimalIntent()
			items := []string{text}
			switch field {
			case "purpose":
				m.Purpose = &text
			case "task_bounds":
				m.TaskBounds = &items
			case "success_criteria":
				m.SuccessCriteria = &items
			}
			if field == "success_criteria" && m.Validate(intentNow) == nil {
				t.Fatal("new Intent accepted retired criteria")
			}
			invalid := text == "\xff" || text == "\ufdd0" || text == "\U0010ffff"
			if err := m.validateAt(intentNow, true); (err != nil) != invalid {
				t.Fatalf("%s text %q: %v", field, text, err)
			}
		}
	}
	for _, count := range []int{0, 64, 65} {
		for _, bounds := range []bool{false, true} {
			m := minimalIntent()
			items := make([]string, count)
			if bounds {
				m.TaskBounds = &items
			} else {
				m.SuccessCriteria = &items
			}
			if err := m.validateAt(intentNow, true); (err == nil) != (count <= 64) {
				t.Fatalf("programmatic array length %d: %v", count, err)
			}
		}
	}
	m := minimalIntent()
	var nilSlice []string
	m.TaskBounds, m.SuccessCriteria = &nilSlice, &nilSlice
	got, err := parseMissionIntent(encodeIntent(t, m), intentNow, true)
	if err != nil || got.TaskBounds == nil || got.SuccessCriteria == nil || len(*got.TaskBounds) != 0 || len(*got.SuccessCriteria) != 0 {
		t.Fatalf("present nil slices must encode as empty arrays: %#v, %v", got, err)
	}
	long := strings.Repeat("x", maxIntentBytes)
	m.Purpose, m.SuccessCriteria = &long, nil
	if err := m.Validate(intentNow); err != nil {
		t.Fatalf("context has no semantic string-length/wire cap: %v", err)
	}
	rejectIntent(t, encodeIntent(t, m))
}
