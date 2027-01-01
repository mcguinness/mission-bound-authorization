package issuer_test

import (
	"context"
	"errors"
	"fmt"

	"mission-bound-authorization/issuer"
)

// A read-only archive with one historical payment record.
type archive struct{}

func (archive) Insert(context.Context, string, string, []byte) error {
	return issuer.ErrUnavailable
}

func (archive) Lookup(_ context.Context, id string) (string, []byte, error) {
	if id != "mission-one" {
		return "", nil, issuer.ErrMissing
	}
	return "event-one", []byte(record), nil
}

func ExampleIssuer_RecoverMission() {
	host := issuer.New(archive{})
	ctx := context.Background()
	snapshot, err := host.RecoverMission(ctx, "mission-one")
	if err != nil {
		fmt.Println(err)
		return
	}
	// Even an expired record can be recovered. Check live authority separately.
	wire, err := snapshot.MarshalJSON()
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println("original bytes preserved", string(wire) == record)
	_, err = host.RecoverMission(ctx, "unknown")
	fmt.Println("missing record", errors.Is(err, issuer.ErrMissing))
	// Output:
	// original bytes preserved true
	// missing record true
}

const record = `{
  "id":"mission-one","issuer":"https://as.example.com",
  "intent":{"goal":"Pay invoices","target_resources":["https://erp.example.com"],"expires_at":"2010-01-02T00:00:00Z"},
  "authority_set":[{"resource":"https://erp.example.com","type":"mission_resource_access","actions":["payments:invoice.read"],"unused":[1e-1,9223372036854775809]}],
  "intent_hash":"sha-256:rkGlyfoeXa74gUvGvcdNW4Ii-zkI-YSVUhFu1zNe3Is",
  "authority_hash":"sha-256:Ny4yKKXvzDotPe5mD9ajLWAiYb4CdEyLt0-Nqw1mP5k",
  "subject":{"iss":"https://as.example.com","sub":"alice"},"approver":{"iss":"https://as.example.com","sub":"bob"},
  "approval_basis":{"type":"direct","consent_principal":{"iss":"https://as.example.com","sub":"bob"},
    "activation":{"approval_event_id":"event-one"},"activation_actor":{"iss":"https://as.example.com","sub":"bob"},
    "root_commitment":"sha-256:Ny4yKKXvzDotPe5mD9ajLWAiYb4CdEyLt0-Nqw1mP5k"},
  "authority_source":{"type":"user_delegated"},"client_id":"ap-agent","policy_version":"policy-v1",
  "approval_event_id":"event-one","created_at":"2010-01-01T00:00:00Z","expires_at":"2010-01-01T12:00:00Z",
  "state":"active","version":1,"derivation_limit":null,"derivation_count":0,"grant_id":null,"status_list_idx":null
}`
