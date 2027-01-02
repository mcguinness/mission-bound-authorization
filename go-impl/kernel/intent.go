// Package kernel models Mission task context and untrusted record representations.
// Validation alone grants no authority.
//
// # Task intake
//
// Start with [ParseMissionIntent] for external semantic JSON, supplying the intake
// time explicitly. For programmatically constructed or mutated [MissionIntent]
// values, call [MissionIntent.Validate]. Both check admission at that time, not
// historical record consistency, approval or permission to execute.
//
// # Check a proposal or preview a candidate
//
// Use [CompileSubmission] without an issuer or database. Check a present
// proposal with [SubmissionAdmission.Validate] against the parsed Intent's
// targets. To preview, pass the same proposal and targets plus a separately
// trusted ceiling to [SubmissionAdmission.DeriveCandidate]. Preview supports
// limited Resource Access. For custom types [SubmissionConfig.WithPreview]
// enables exact matching or literal permission intersection. The caller
// checks task coverage.
//
// # Commitments
//
// Pass the validated Intent to core.ComputeAnchor with core.TypeIntent and the
// issuer. core.VerifyAnchor compares against an expected commitment obtained
// from a trusted source. Neither operation authenticates approval.
//
// # Records
//
// Use [CompileRecords] and [Records.ParseSnapshot] for a host-defined
// set of historical grant and proposal rules. Keep [Records.Pin] with
// independent evidence of origin.
//
// [MissionRecord] and its authority/provenance types are mutable, untrusted wire
// representations. [NewPaymentRecordValidator] validates original stored record
// bytes using the embedded payment artifacts. Use [ParseMissionSnapshot]
// to retain a validated copy under the default payment rules. Direct JSON
// decoding and the state/expiry predicates do not establish consistency
// or ownership.
package kernel

import (
	"encoding/json/v2"
	"fmt"
	"math"
	"regexp"
	"strings"
	"time"
	"unicode/utf16"

	"mission-bound-authorization/core"
)

// MissionIntent is semantic task context, not the external Submission envelope.
// Keeping it separate from approved authority prevents "pay invoices" prose
// from being mistaken for permission to execute a payment.
// Core semantic members are supported; unknown members remain refused.
// Validate after mutation. This mutable value is not an approved snapshot.
//
// @spec mission#mission-intent
type MissionIntent struct {
	// Goal is shown to the approver, not interpreted as executable permission.
	// Its 4096-unit UTF-16 limit matches the TS reference, including emoji.
	Goal string `json:"goal"`
	// GoalLang declares the language of task prose for rendering, not authority.
	// Syntax validation proves neither that prose uses this language nor that a
	// tag is registered. Preserve spelling: even casing is committed by intent_hash.
	GoalLang *string `json:"goal_lang,omitzero"`
	// TargetResources limits which resources the client requests for the task;
	// naming the ERP here does not grant access to it or select a token audience.
	TargetResources []string `json:"target_resources"`
	// ExpiresAt is the client's requested lifetime ceiling; approval may shorten it.
	// Preserve its spelling because rewriting an equivalent time changes intent_hash.
	ExpiresAt string `json:"expires_at"`
	// TaskBounds are prose for disclosure and audit, not enforced constraints.
	// "Never pay more than $500" does not enforce a payment limit;
	// enforcement requires approved structured authority and a runtime check.
	// Absence and an explicit empty value are different submitted documents.
	// Preserve that distinction: intent_hash commits to content, not our
	// interpretation that two requests mean roughly the same thing.
	// Pointers with omitzero omit nil without discarding present empty values.
	TaskBounds *[]string `json:"task_bounds,omitzero"`
	// SuccessCriteria preserves historical commitments. New Intents must omit it.
	SuccessCriteria *[]string `json:"success_criteria,omitzero"`
	// Purpose is a configured-mapping lookup key, not permission. It is inert
	// after approval. The draft calls this a URI; the frozen validator accepts
	// any string, so this reference-compatible parser does not check URI syntax.
	Purpose *string `json:"purpose,omitzero"`
	// RequestedDerivationLimit asks for a ceiling on successful credential
	// issuance operations, not API calls or individual tokens returned.
	// Asking for ten does not authorize ten: approval establishes an AS-clamped
	// effective limit. Counters and issuance enforcement belong to later steps.
	// Binary64 matches the reference: large integers may round before validation;
	// nil preserves omission, which requests no ceiling rather than zero.
	RequestedDerivationLimit *float64 `json:"requested_derivation_limit,omitzero"`
}

const maxIntentBytes = 65536

// ParseMissionIntent validates external semantic JSON at the supplied intake time.
// Check the byte bound before decoding to bound work on untrusted submissions;
// inject now so admission checks agree on when the requested lifetime runs out.
// It is not a PAR/Submission-envelope endpoint, approval or authority derivation.
//
// @spec mission#mission-intent
// @spec mission#submission-via-par
func ParseMissionIntent(data []byte, now time.Time) (MissionIntent, error) {
	if len(data) > maxIntentBytes {
		return MissionIntent{}, fmt.Errorf("intent exceeds %d bytes", maxIntentBytes)
	}
	return parseMissionIntent(data, now, false)
}

func parseMissionIntent(data []byte, now time.Time, recorded bool) (MissionIntent, error) {
	value, err := core.ParseStrict(data)
	if err != nil {
		return MissionIntent{}, err
	}
	// Check decoded names before typed decoding can conflate null and absence.
	obj, _ := value.(map[string]any)
	if _, present := obj["success_criteria"]; present && !recorded {
		return MissionIntent{}, fmt.Errorf("%w: unknown Intent member success_criteria", errSubmissionRequest)
	}
	var intent MissionIntent
	// Keep the schema in MissionIntent's tags. Typed hooks reject null before
	// it can become omission or empty prose; unknown members cannot disappear
	// because dropping one could change the task covered by intent_hash.
	if err := json.Unmarshal(data, &intent,
		json.RejectUnknownMembers(true),
		json.WithUnmarshalers(intentJSONUnmarshalers),
	); err != nil {
		return MissionIntent{}, err
	}
	if err := intent.validate(now); err != nil {
		return MissionIntent{}, err
	}
	return intent, nil
}

// Validate applies the same time-sensitive semantic rules to programmatic values.
// Going through the wire representation also catches invalid Unicode that Go
// strings can hold, so constructing a struct cannot bypass the JSON safety gate.
// The transport byte bound belongs to ParseMissionIntent, not this method:
// a large internal value can be valid without being admissible as a submission.
// No validation result authenticates a caller or grants authority.
func (m MissionIntent) Validate(now time.Time) error {
	return m.validateAt(now, false)
}

func (m MissionIntent) validateAt(now time.Time, recorded bool) error {
	data, err := json.Marshal(m)
	if err != nil {
		return err
	}
	_, err = parseMissionIntent(data, now, recorded)
	return err
}

func (m MissionIntent) validate(now time.Time) error {
	// Disclosure metadata is checked as submitted, never normalized or used
	// as permission. Empty prose entries are valid; JSON null entries are not.
	if m.GoalLang != nil && !wellFormedLanguageTag(*m.GoalLang) {
		return fmt.Errorf("goal_lang must be a well-formed BCP47 language tag")
	}
	if m.TaskBounds != nil && len(*m.TaskBounds) > 64 {
		return fmt.Errorf("task_bounds must contain at most 64 strings")
	}
	if m.SuccessCriteria != nil && len(*m.SuccessCriteria) > 64 {
		return fmt.Errorf("success_criteria must contain at most 64 strings")
	}
	// ParseStrict has already established finite binary64. Integrality here
	// must not impose a Go integer-width ceiling on the client's request.
	if n := m.RequestedDerivationLimit; n != nil && (*n < 1 || math.Trunc(*n) != *n) {
		return fmt.Errorf("requested_derivation_limit must be an integer >= 1")
	}
	if n := len(utf16.Encode([]rune(m.Goal))); n == 0 || n > 4096 {
		return fmt.Errorf("goal must contain 1–4096 UTF-16 code units")
	}
	if len(m.TargetResources) == 0 || len(m.TargetResources) > 64 {
		return fmt.Errorf("target_resources must contain 1–64 strings")
	}
	for _, resource := range m.TargetResources {
		if !validResourceURI(resource, false) {
			return fmt.Errorf("target_resources contains an invalid absolute URI")
		}
	}
	if !intentExpiry.MatchString(m.ExpiresAt) {
		return fmt.Errorf("expires_at must be an RFC3339 date-time")
	}
	expiry, err := time.Parse(time.RFC3339Nano, strings.ToUpper(m.ExpiresAt))
	if err != nil || !expiry.After(now) {
		return fmt.Errorf("expires_at must be a valid RFC3339 date-time strictly after intake")
	}
	return nil
}

// RFC5646 section 2.1: privateuse or language/extlang, script, region,
// variants, extensions and privateuse suffix. Uniqueness is checked separately.
var languageTagSyntax = regexp.MustCompile(`^(x(-[a-z0-9]{1,8})+|` +
	`([a-z]{2,3}(-[a-z]{3}){0,3}|[a-z]{4}|[a-z]{5,8})` +
	`(-[a-z]{4})?(-([a-z]{2}|[0-9]{3}))?` +
	`(-([a-z0-9]{5,8}|[0-9][a-z0-9]{3}))*` +
	`(-[0-9a-wy-z](-[a-z0-9]{2,8})+)*(-x(-[a-z0-9]{1,8})+)?)$`)

// @spec mission#mission-intent
func wellFormedLanguageTag(tag string) bool {
	// Approved deviation: reject non-ASCII before case folding, so Kelvin signs
	// cannot become ASCII k as in the frozen TS helper. Never rewrite the field.
	for i := range len(tag) {
		if tag[i] >= 128 {
			return false
		}
	}
	lower := strings.ToLower(tag)
	// RFC5646's fixed grandfathered list is accepted without registry lookups
	// or replacement with preferred tags, which would change committed content.
	switch lower {
	case "en-gb-oed", "i-ami", "i-bnn", "i-default", "i-enochian", "i-hak",
		"i-klingon", "i-lux", "i-mingo", "i-navajo", "i-pwn", "i-tao", "i-tay",
		"i-tsu", "sgn-be-fr", "sgn-be-nl", "sgn-ch-de", "art-lojban", "cel-gaulish",
		"no-bok", "no-nyn", "zh-guoyu", "zh-hakka", "zh-min", "zh-min-nan", "zh-xiang":
		return true
	}
	if !languageTagSyntax.MatchString(lower) {
		return false
	}
	if strings.HasPrefix(lower, "x-") {
		return true
	}
	variants, singletons := map[string]bool{}, map[string]bool{}
	inExtension := false
	for _, sub := range strings.Split(lower, "-")[1:] {
		if sub == "x" {
			break // Private-use content has no variant/singleton uniqueness rule.
		}
		if len(sub) == 1 {
			if singletons[sub] {
				return false
			}
			singletons[sub] = true
			inExtension = true
		} else if !inExtension && (len(sub) >= 5 || len(sub) == 4 && sub[0] >= '0' && sub[0] <= '9') {
			if variants[sub] {
				return false
			}
			variants[sub] = true
		}
	}
	return true
}

// time.Parse alone accepts comma fractions and some non-RFC3339 widths/ranges.
var intentExpiry = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt]([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](\.[0-9]+)?([Zz]|[+-]([01][0-9]|2[0-3]):[0-5][0-9])$`)
