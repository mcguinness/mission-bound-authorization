package issuer

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"mission-bound-authorization/kernel"
)

// ErrUntrustedRecord indicates an issuer, configuration or provenance mismatch.
var ErrUntrustedRecord = errors.New("untrusted Mission record")

// RecordProvenance authenticates the exact snapshot bytes against independent
// trusted evidence and returns the historical [kernel.Records.Pin] from that
// evidence. Never echo the parser pin or trust a record's own claims.
// Verify proposed successor bytes against a preauthorized revision as well.
// Checks must be concurrent-safe and side-effect free. A write may still fail.
type RecordProvenance func(context.Context, kernel.MissionSnapshot) ([32]byte, error)

type archiveRules struct {
	issuer  string
	records kernel.Records
	verify  RecordProvenance
}

// NewArchive binds a caller-owned store to an issuer and historical rule set.
// Parse imports with [kernel.Records.ParseSnapshot]. Creation, recovery and
// both sides of conditional updates require independent provenance. The host
// bounds input sizes and owns lifecycle decisions, live policy and approval.
func NewArchive(store Store, expectedIssuer string, records *kernel.Records, provenance RecordProvenance) (*Issuer, error) {
	if store == nil || strings.TrimSpace(expectedIssuer) == "" || records.Pin() == ([32]byte{}) || provenance == nil {
		return nil, errors.New("archive requires storage, issuer, compiled records and provenance")
	}
	return &Issuer{store: store, archive: &archiveRules{expectedIssuer, *records, provenance}}, nil
}

func (i *Issuer) parseRecord(ctx context.Context, data []byte) (kernel.MissionSnapshot, error) {
	if i.archive == nil {
		return kernel.ParseMissionSnapshot(data)
	}
	return i.archive.records.ParseSnapshot(ctx, data)
}

func (i *Issuer) checkRecord(ctx context.Context, s kernel.MissionSnapshot) error {
	if i.archive == nil {
		if s.RecordPin() != ([32]byte{}) {
			return ErrUntrustedRecord
		}
		return nil
	}
	var view struct {
		Issuer string `json:"issuer"`
	}
	if s.RecordPin() != i.archive.records.Pin() || s.DecodeView(&view) != nil || view.Issuer != i.archive.issuer {
		return ErrUntrustedRecord
	}
	pin, err := i.archive.verify(ctx, s)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrUntrustedRecord, err)
	}
	if pin != s.RecordPin() {
		return ErrUntrustedRecord
	}
	return ctx.Err()
}
