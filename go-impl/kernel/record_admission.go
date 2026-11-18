package kernel

import (
	"context"
	"crypto/sha256"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
)

// Host-only source configuration. Both roles consume {entry,target_resources}.
// No caller-selected policy, adapter callback or authenticated pin is exposed.
type recordRoleConfig struct{ Schema, Policy string }
type recordModelConfig struct {
	Type               string
	Recorded, Proposal recordRoleConfig
	MaxInputBytes      int // Contextual artifact input, before schema evaluation.
	LegacyPayment      bool
}
type recordModel struct {
	roles  [2]authorityModel
	limit  int
	legacy bool
}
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
		if config.LegacyPayment {
			if config.Type != MissionResourceAccess || config.Recorded != (recordRoleConfig{}) || config.Proposal != (recordRoleConfig{}) || config.MaxInputBytes != 0 {
				return nil, fmt.Errorf("legacy payment requires its explicit, unmodified contract")
			}
			a.models[config.Type] = recordModel{legacy: true}
			continue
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

// NewPaymentRecordValidator opts into the embedded stored payment artifacts for
// both recorded entries and proposals. Construct once using trusted host settings:
//
//	v, err := kernel.NewPaymentRecordValidator(kernel.CELCostLimit(20_000))
//	if err != nil { return err }
//	return v.ValidateJSON(ctx, recordBytes)
func NewPaymentRecordValidator(limits ...CELCostLimit) (RecordValidator, error) {
	a, err := newRecordAdmission([]recordModelConfig{paymentStoredCandidateConfig()}, limits...)
	if err != nil {
		return nil, err
	}
	return a, nil
}

func (a *recordAdmission) ValidateJSON(ctx context.Context, data []byte) error {
	return a.validateJSON(ctx, data)
}

var defaultRecordAdmission, defaultRecordAdmissionError = newRecordAdmission([]recordModelConfig{
	{Type: MissionResourceAccess, LegacyPayment: true},
})

func (a *recordAdmission) validateJSON(ctx context.Context, data []byte) error {
	return a.validate(ctx, data, nil)
}

func (a *recordAdmission) validate(ctx context.Context, data []byte, legacyGate *authorityModel) error {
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
			if model.legacy {
				if err := validateLegacyEntry(ctx, raw.MissionRecord, entry, role, legacyGate); err != nil {
					return fmt.Errorf("%s[%d] %w", label, i, err)
				}
				continue
			}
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

func validateLegacyEntry(ctx context.Context, r MissionRecord, entry jsontext.Value, role int, gate *authorityModel) error {
	if role == 0 {
		var value AuthorityEntry
		if err := decodeLosslessRecord(entry, &value); err != nil {
			return err
		}
		if gate != nil {
			allow, _, err := gate.evaluate(ctx, gate.identity, authorityDecide, string(entry))
			if err != nil {
				return fmt.Errorf("artifact: %w", err)
			}
			if !allow {
				return fmt.Errorf("artifact denied")
			}
		}
		r.AuthoritySet = []AuthorityEntry{value}
	} else {
		var value ProposedAuthorityEntry
		if err := decodeLosslessRecord(entry, &value); err != nil {
			return err
		}
		r.ProposedAuthority = new([]ProposedAuthorityEntry{value})
	}
	return r.validateAuthority()
}
