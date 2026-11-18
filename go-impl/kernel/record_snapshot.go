package kernel

import (
	"bytes"
	"encoding/json/v2"
	"errors"
)

// MissionSnapshot owns original core/direct record JSON accepted by the default
// payment record validator. Acceptance does not authenticate approval or establish
// live authority. The zero value has no record. Synchronize replacement with any
// other access to the same variable.
type MissionSnapshot struct {
	data []byte // Never mutated after admission, even when a snapshot is copied.
}

var errEmptyMissionSnapshot = errors.New("empty Mission snapshot")

// ParseMissionSnapshot copies data before validation and keeps that exact copy
// on success. Callers must not mutate data while this call is in progress and
// must apply any whole-record size limit before calling.
func ParseMissionSnapshot(data []byte) (MissionSnapshot, error) {
	owned := bytes.Clone(data)
	if err := validateRecordJSON(owned); err != nil {
		return MissionSnapshot{}, err
	}
	return MissionSnapshot{data: owned}, nil
}

// MarshalJSON returns a detached copy of the exact bytes passed to admission.
// An enclosing JSON encoder can reformat the value it embeds.
func (s MissionSnapshot) MarshalJSON() ([]byte, error) {
	if len(s.data) == 0 {
		return nil, errEmptyMissionSnapshot
	}
	return bytes.Clone(s.data), nil
}

// DecodeView decodes a detached Go projection into dst using JSON v2. Use a
// fresh destination for each view. An accepted record may not fit dst, or a
// numeric field may round on decode. Use jsontext.Value for fields whose
// original tokens matter; MarshalJSON returns the authoritative bytes.
func (s MissionSnapshot) DecodeView(dst any) error {
	data, err := s.MarshalJSON()
	if err != nil {
		return err
	}
	return json.Unmarshal(data, dst)
}

// UnmarshalJSON replaces the receiver only after complete default validation.
// On error from this method, the previous snapshot is unchanged. Call it
// directly for whole-document replacement: an enclosing decoder can report
// an error after passing a valid value to this method (for example, trailing
// input in JSON v2). For an enclosing document, decode into a temporary value.
func (s *MissionSnapshot) UnmarshalJSON(data []byte) error {
	next, err := ParseMissionSnapshot(data)
	if err != nil {
		return err
	}
	*s = next
	return nil
}
