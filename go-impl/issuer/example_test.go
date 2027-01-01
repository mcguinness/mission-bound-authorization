package issuer_test

import (
	"context"
	"errors"
	"fmt"
	"time"

	"mission-bound-authorization/issuer"
	"mission-bound-authorization/kernel"
)

func ExampleIssuer_Submit() {
	host, err := issuer.NewWithSubmissions(nil, kernel.SubmissionConfig{
		Type:          kernel.MissionResourceAccess,
		Schema:        `{"properties":{"actions":{"const":["inspect"]}}}`,
		Policy:        `input.proposal.resource == "https://ops.example/east"`,
		MaxInputBytes: 4096,
	})
	if err != nil {
		fmt.Println(err)
		return
	}
	ctx := context.Background()
	expiry := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	envelope := fmt.Appendf(nil, `{"intent":{"goal":"Inspect east","target_resources":["https://ops.example/east"],"expires_at":%q}}`, expiry)
	proposal := []byte(`[{"type":"mission_resource_access","resource":"https://ops.example/east","actions":["inspect"]}]`)
	id, err := host.Submit(ctx, envelope, proposal)
	if err != nil {
		fmt.Println(err)
		return
	}

	// In the trusted host, after authorizing disclosure to this caller.
	ceiling := kernel.AuthorityCeiling(`[{"type":"mission_resource_access","resource":"https://ops.example/east","actions":["inspect"]}]`)
	preview, err := host.DeriveCandidate(ctx, id, ceiling)
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(string(preview))

	// An explicit empty proposal can be retained but cannot be previewed.
	emptyID, err := host.Submit(ctx, envelope, []byte("[]"))
	if err != nil {
		fmt.Println(err)
		return
	}
	_, err = host.DeriveCandidate(ctx, emptyID, ceiling)
	fmt.Println("empty preview refused", errors.Is(err, kernel.ErrDerivationUnsupported))
	// Output:
	// [{"type":"mission_resource_access","resource":"https://ops.example/east","actions":["inspect"]}]
	// empty preview refused true
}
