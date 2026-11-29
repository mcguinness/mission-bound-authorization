package kernel

import (
	"context"
	_ "embed"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"strings"
	"sync"
)

//go:embed artifacts/payment-intake.cel
var paymentIntakePolicy string

var paymentIntakeSchema = sync.OnceValues(func() (authorityJSONSchema, error) {
	return compileAuthoritySchema(paymentStoredProposalSchema)
})

var paymentIntakeDecision = sync.OnceValues(func() (authorityCEL, error) {
	return compileAuthorityCEL(strings.ReplaceAll(paymentIntakePolicy, "input.proposal.", "input.entry."))
})

// ValidatePaymentProposal checks the separately carried authorization_details
// value against the payment proposal schema and intake policy. It does not
// derive a ceiling or make an approval decision. Omission is handled by the
// caller; an explicit empty array is structurally valid, not authority.
func ValidatePaymentProposal(ctx context.Context, data []byte, targets []string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(data) > maxIntentBytes {
		return fmt.Errorf("authorization_details exceeds %d bytes", maxIntentBytes)
	}
	var entries []jsontext.Value
	if err := json.Unmarshal(data, &entries); err != nil {
		return fmt.Errorf("authorization_details: %w", err)
	}
	if entries == nil || len(entries) > maxAuthorityProposalEntries {
		return fmt.Errorf("authorization_details must be an array of at most %d entries", maxAuthorityProposalEntries)
	}
	schema, err := paymentIntakeSchema()
	if err != nil {
		return err
	}
	policy, err := paymentIntakeDecision()
	if err != nil {
		return err
	}
	for index, entry := range entries {
		input, err := json.Marshal(struct {
			Entry   jsontext.Value `json:"entry"`
			Targets []string       `json:"target_resources"`
		}{entry, targets})
		if err != nil {
			return err
		}
		if len(input) > authorityCELInputLimit {
			return fmt.Errorf("authorization_details[%d] artifact input exceeds size bound", index)
		}
		if err := schema.Validate(string(input)); err != nil {
			return fmt.Errorf("authorization_details[%d]: %w", index, err)
		}
		allow, err := policy.Decide(ctx, string(input))
		if err != nil {
			return fmt.Errorf("authorization_details[%d]: %w", index, err)
		}
		if !allow {
			return fmt.Errorf("authorization_details[%d] denied by payment intake policy", index)
		}
	}
	return ctx.Err()
}
