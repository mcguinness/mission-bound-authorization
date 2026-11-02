package kernel

import (
	"encoding/json/v2"
	"fmt"
)

// intentStringJSON refuses null even inside prose arrays. The default decoder
// turns [null] into []string{""}, but [""] is a different committed document.
// A separate typed decode preserves valid string spelling without coercion.
var intentStringJSON = json.UnmarshalFunc(func(data []byte, dst *string) error {
	var text *string
	if err := json.Unmarshal(data, &text); err != nil {
		return err
	}
	if text == nil {
		return fmt.Errorf("Intent string must not be null")
	}
	*dst = *text
	return nil
})

// Register concrete Go destinations, not JSON member-name dispatch. *string
// covers scalar strings and array elements. **T covers the *T optional fields
// of MissionIntent: nil means absent, not permission to accept explicit null.
// These rules belong to Intent only; a record has some explicitly nullable fields.
var intentJSONUnmarshalers = json.JoinUnmarshalers(
	intentStringJSON,
	json.UnmarshalFunc(decodeIntentOptional[string]),
	json.UnmarshalFunc(decodeIntentOptional[[]string]),
	json.UnmarshalFunc(decodeIntentOptional[float64]),
)

// decodeIntentOptional is invoked only for a present member. Decode into a
// fresh pointer so null is observable before assignment. A present empty string
// or array keeps a non-nil pointer, preserving its distinction from omission.
// The type parameter stays concrete throughout; it is not a dynamic JSON value.
func decodeIntentOptional[T string | []string | float64](data []byte, dst **T) error {
	var value *T
	// Retain the string hook for null elements of optional prose arrays. This
	// nested decode does not inherit the outer call's unmarshalers implicitly.
	if err := json.Unmarshal(data, &value, json.WithUnmarshalers(intentStringJSON)); err != nil {
		return err
	}
	if value == nil {
		return fmt.Errorf("optional Intent member must be omitted rather than null")
	}
	*dst = value
	return nil
}
