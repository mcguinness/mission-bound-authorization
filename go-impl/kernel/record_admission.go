package kernel

import (
	"context"
	"crypto/sha256"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"maps"
	"slices"
	"sync"
)

// RecordRoleConfig checks {entry,target_resources} with JSON Schema and
// a boolean CEL policy over input.entry and input.target_resources.
// Include the domain's target binding in the rules.
type RecordRoleConfig struct{ Schema, Policy string }

// RecordModelConfig defines distinct stored grant and stored proposal
// contracts for one entry type. MaxInputBytes bounds each contextual input
// before evaluation (1 to 65536). These rules do not govern new submissions.
type RecordModelConfig struct {
	Type               string
	Recorded, Proposal RecordRoleConfig
	MaxInputBytes      int
}

type recordRoleConfig = RecordRoleConfig
type recordModelConfig = RecordModelConfig

type recordModel struct {
	roles [2]authorityModel
	limit int
}

const maxAuthorityProposalEntries = 64

type recordAdmission struct {
	models map[string]recordModel // Owned at construction; never updated during admission.
}

func newRecordAdmission(configs []recordModelConfig, limits ...CELCostLimit) (*recordAdmission, error) {
	budget, err := resolveCELCostLimit(limits)
	if err != nil {
		return nil, err
	}
	a := &recordAdmission{models: make(map[string]recordModel)}
	for _, config := range configs {
		if _, exists := a.models[config.Type]; exists || config.Type == "" {
			return nil, fmt.Errorf("empty or duplicate model %q", config.Type)
		}
		if config.MaxInputBytes <= 0 || config.MaxInputBytes > authorityCELInputLimit {
			return nil, fmt.Errorf("artifact input limit must be in [1,%d]", authorityCELInputLimit)
		}
		var roles [2]authorityModel
		for i, role := range []recordRoleConfig{config.Recorded, config.Proposal} {
			if role.Schema == "" || role.Policy == "" {
				return nil, fmt.Errorf("model %q missing role %d", config.Type, i)
			}
			schema, err := compileAuthoritySchema(role.Schema)
			if err != nil {
				return nil, err
			}
			policy, err := budget.compile(role.Policy)
			if err != nil {
				return nil, err
			}
			pin := sha256.Sum256([]byte("record-context-v1/" + budget.engineIdentity() + "/jsonschema-v6.0.3/adapters-v2\x00" + fmt.Sprintf("%s\x00%d\x00%d\x00", config.Type, i, config.MaxInputBytes) + role.Schema + "\x00" + role.Policy))
			roles[i] = authorityModel{identity: authorityIdentity{config.Type, pin}, schema: schema, decision: policy}
		}
		a.models[config.Type] = recordModel{roles: roles, limit: config.MaxInputBytes}
	}
	return a, nil
}

// RecordValidator checks original record bytes. Any non-nil error refuses the
// record; successful validation does not authenticate approval or grant authority.
type RecordValidator interface {
	ValidateJSON(context.Context, []byte) error
}

// NewPaymentRecordValidator compiles the embedded stored payment artifacts for
// both recorded entries and proposals. Construct once using trusted host settings:
//
//	v, err := kernel.NewPaymentRecordValidator(kernel.CELCostLimit(20_000))
//	if err != nil { return err }
//	return v.ValidateJSON(ctx, recordBytes)
func NewPaymentRecordValidator(limits ...CELCostLimit) (RecordValidator, error) {
	a, err := newRecordAdmission([]recordModelConfig{paymentStoredConfig()}, limits...)
	if err != nil {
		return nil, err
	}
	return a, nil
}

var defaultRecordAdmission = sync.OnceValues(func() (RecordValidator, error) { return NewPaymentRecordValidator() })

// PaymentRecordConfig returns the embedded legacy stored payment rules.
func PaymentRecordConfig() RecordModelConfig { return paymentStoredConfig() }

// Records holds immutable, concurrently reusable historical admission rules.
type Records struct {
	admission *recordAdmission
	pin       [32]byte
}

// CompileRecords compiles trusted host definitions. Both roles are required
// for every type. No default types are registered.
func CompileRecords(configs []RecordModelConfig, limits ...CELCostLimit) (*Records, error) {
	if len(configs) == 0 {
		return nil, fmt.Errorf("record definitions required")
	}
	a, err := newRecordAdmission(configs, limits...)
	if err != nil {
		return nil, err
	}
	// Fixed-width role digests include type, role, artifacts and engine limits.
	bundle := []byte("mission-records-v1")
	for _, name := range slices.Sorted(maps.Keys(a.models)) {
		for _, role := range a.models[name].roles {
			bundle = append(bundle, role.identity.pin[:]...)
		}
	}
	return &Records{a, sha256.Sum256(bundle)}, nil
}

// Pin identifies the complete configuration independent of registration order.
// Persist it with trusted provenance outside the record. A digest alone proves
// no origin. A nil or uninitialized receiver returns zero.
func (r *Records) Pin() [32]byte {
	if r == nil {
		return [32]byte{}
	}
	return r.pin
}

func (a *recordAdmission) ValidateJSON(ctx context.Context, data []byte) error {
	if a == nil || a.models == nil {
		return fmt.Errorf("unconfigured record admission")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	var raw admissionRecord
	if err := decodeLosslessRecord(data, &raw); err != nil {
		return err
	}
	if err := validateRecordProfile(raw.MissionRecord); err != nil {
		return err
	}
	if err := validateRecordConsistency(raw.MissionRecord, raw.AuthoritySet, raw.ProposedAuthority); err != nil {
		return err
	}
	groups := [2][]jsontext.Value{raw.AuthoritySet, nil}
	if raw.ProposedAuthority != nil {
		groups[1] = *raw.ProposedAuthority
		if len(groups[1]) > maxAuthorityProposalEntries {
			return fmt.Errorf("proposal exceeds %d entries", maxAuthorityProposalEntries)
		}
	}
	for role, entries := range groups {
		for i, entry := range entries {
			var header struct {
				Type string `json:"type"`
			}
			if err := json.Unmarshal(entry, &header); err != nil {
				return err
			}
			if header.Type == "" {
				return fmt.Errorf("authority entry type must be nonempty")
			}
			model, exists := a.models[header.Type]
			if !exists {
				return fmt.Errorf("unsupported authority entry type %q", header.Type)
			}
			label := [2]string{"authority_set", "proposed_authority"}[role]
			input, err := json.Marshal(struct {
				Entry   jsontext.Value `json:"entry"`
				Targets []string       `json:"target_resources"`
			}{entry, raw.Intent.TargetResources})
			if err != nil {
				return err
			}
			if model.limit <= 0 || len(input) > model.limit {
				return fmt.Errorf("%s[%d] artifact input exceeds configured limit", label, i)
			}
			handle := model.roles[role]
			allow, _, err := handle.evaluate(ctx, handle.identity, authorityDecide, string(input))
			if err != nil {
				return fmt.Errorf("%s[%d] artifact: %w", label, i, err)
			}
			if !allow {
				return fmt.Errorf("%s[%d] artifact denied", label, i)
			}
		}
	}
	return ctx.Err()
}
