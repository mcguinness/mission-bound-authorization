package kernel

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"fmt"
	"strings"
)

// These exact build-time assets are host wiring, never request-selected paths,
// policy text or claimed digests. The dependency versions are pinned by go.mod.
//
//go:embed artifacts/payment-record.schema.json
var paymentRecordSchema string

//go:embed artifacts/payment-record.cel
var paymentRecordPolicy string

//go:embed artifacts/payment-stored-proposal.schema.json
var paymentStoredProposalSchema string

//go:embed artifacts/payment-stored-proposal.cel
var paymentStoredProposalPolicy string

// paymentStoredCandidateConfig is host wiring, not the default or a parity claim.
// Stored roles have distinct value rules; proposal intake is separate.
func paymentStoredCandidateConfig() recordModelConfig {
	return recordModelConfig{
		Type: MissionResourceAccess, MaxInputBytes: authorityCELInputLimit,
		Recorded: recordRoleConfig{
			Schema: `{"type":"object","required":["entry","target_resources"],"additionalProperties":false,"properties":{"entry":` + paymentRecordSchema + `,"target_resources":{"type":"array","items":{"type":"string"}}}}`,
			Policy: `input.entry.resource in input.target_resources && (` + strings.ReplaceAll(paymentRecordPolicy, "input.", "input.entry.") + `)`,
		},
		Proposal: recordRoleConfig{Schema: paymentStoredProposalSchema, Policy: paymentStoredProposalPolicy},
	}
}

// paymentRecordAdmission is an opt-in additional gate, NOT a replacement for
// validateRecordJSON. Only recorded entries use artifacts; proposals retain their
// existing typed contract. Known recorded controls and bindings are validated;
// source authentication and runtime enforcement remain separate. Only accessed extension numbers
// must meet CEL exact-number/token/exponent limits; all input has a nesting bound.
// Default record admission has neither these numeric restrictions nor the byte cap.
// No accepted snapshot, authenticated approval or runtime permission is returned.
type paymentRecordAdmission struct{ model authorityModel }

// NewPaymentRecordGateValidator keeps legacy validation and adds an artifact
// gate for recorded entries only. It does not replace stored proposal checks.
func NewPaymentRecordGateValidator(limits ...CELCostLimit) (RecordValidator, error) {
	a, err := newPaymentRecordAdmission(limits...)
	if err != nil {
		return nil, err
	}
	return a, nil
}

func (a paymentRecordAdmission) ValidateJSON(ctx context.Context, data []byte) error {
	return a.validateJSON(ctx, data)
}

func newPaymentRecordAdmission(limits ...CELCostLimit) (paymentRecordAdmission, error) {
	budget, err := resolveCELCostLimit(limits)
	if err != nil {
		return paymentRecordAdmission{}, err
	}
	schema, err := compileAuthoritySchema(paymentRecordSchema)
	if err != nil {
		return paymentRecordAdmission{}, err
	}
	policy, err := budget.compile(paymentRecordPolicy)
	if err != nil {
		return paymentRecordAdmission{}, err
	}
	// NUL-separated schema/policy source cannot be confused with caller identity.
	// This labels bundled content; it is not an approval or supply-chain signature.
	pin := sha256.Sum256([]byte("payment-record-v1/" + budget.engineIdentity() + "/jsonschema-v6.0.3/adapters-v2\x00" + paymentRecordSchema + "\x00" + paymentRecordPolicy))
	return paymentRecordAdmission{authorityModel{
		identity: authorityIdentity{"payment-record-v1", authorityBundleDigest(pin)},
		schema:   schema, decision: policy,
	}}, nil
}

func (a paymentRecordAdmission) validateJSON(ctx context.Context, data []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(data) > authorityCELInputLimit {
		return fmt.Errorf("payment record exceeds %d bytes", authorityCELInputLimit)
	}
	if err := validateRecordJSONWithModel(ctx, data, &a.model); err != nil {
		return err
	}
	return ctx.Err()
}
