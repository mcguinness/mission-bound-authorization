package kernel

import (
	"context"
	_ "embed"
	"fmt"
	"strings"
)

// These build-time assets are host wiring, never request-selected paths or policy.
//
//go:embed artifacts/payment-record.schema.json
var paymentRecordSchema string

//go:embed artifacts/payment-record.cel
var paymentRecordPolicy string

//go:embed artifacts/payment-stored-proposal.schema.json
var paymentStoredProposalSchema string

//go:embed artifacts/payment-stored-proposal.cel
var paymentStoredProposalPolicy string

func paymentStoredConfig() recordModelConfig {
	return recordModelConfig{
		Type: MissionResourceAccess, MaxInputBytes: authorityCELInputLimit,
		Recorded: recordRoleConfig{
			Schema: `{"type":"object","required":["entry","target_resources"],"additionalProperties":false,"properties":{"entry":` + paymentRecordSchema + `,"target_resources":{"type":"array","items":{"type":"string"}}}}`,
			Policy: `input.entry.resource in input.target_resources && (` + strings.ReplaceAll(paymentRecordPolicy, "input.", "input.entry.") + `)`,
		},
		Proposal: recordRoleConfig{Schema: paymentStoredProposalSchema, Policy: paymentStoredProposalPolicy},
	}
}

// NewPaymentRecordGateValidator retains the 64 KiB whole-record limit before parsing.
//
// Deprecated: use NewPaymentRecordValidator and enforce any whole-record limit
// separately. Both constructors use the same stored-record validation policy.
func NewPaymentRecordGateValidator(limits ...CELCostLimit) (RecordValidator, error) {
	v, err := NewPaymentRecordValidator(limits...)
	if err != nil {
		return nil, err
	}
	return sizeLimitedPaymentValidator{v}, nil
}

type sizeLimitedPaymentValidator struct{ validator RecordValidator }

func (v sizeLimitedPaymentValidator) ValidateJSON(ctx context.Context, data []byte) error {
	const maxRecordBytes = 64 << 10
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(data) > maxRecordBytes {
		return fmt.Errorf("payment record exceeds %d bytes", maxRecordBytes)
	}
	return v.validator.ValidateJSON(ctx, data)
}
