package core

import (
	"encoding/json/jsontext"
	"fmt"
	"math/rand/v2"
	"testing"
)

// Fixed samples supplement the exact TS vectors; they do not prove all JSON.
// Every generated value is valid I-JSON, so every unexpected error is fatal.
// @spec mission#canonicalization
// @spec mission#integrity-anchors
func TestAnchorSampledInvariants(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	for sample := 0; sample < 128; sample++ {
		n := rng.IntN(1_000_000)
		t.Run(fmt.Sprintf("%03d", sample), func(t *testing.T) {
			value := jsontext.Value(fmt.Sprintf(`{"z":%d,"😀":[true,null,%d],"a":{"b":%d,"a":"x"}}`, n, n, sample))
			reordered := jsontext.Value(fmt.Sprintf(`{"a":{"a":"x","b":%d},"😀":[true,null,%d],"z":%d}`, sample, n, n))
			canonical, err := CanonicalizeJSON(value)
			if err != nil {
				t.Fatal(err)
			}
			same, err := CanonicalizeJSON(reordered)
			if err != nil || same != canonical {
				t.Fatalf("member order changed canonical bytes: %q, %v; want %q", same, err, canonical)
			}
			again, err := CanonicalizeJSON(jsontext.Value(canonical))
			if err != nil || again != canonical {
				t.Fatalf("canonicalization not idempotent: %q, %v", again, err)
			}
			anchor, err := ComputeAnchor(TypeIntent, vectorIssuer, value)
			if err != nil {
				t.Fatal(err)
			}
			orderedAnchor, err := ComputeAnchor(TypeIntent, vectorIssuer, reordered)
			if err != nil || orderedAnchor != anchor {
				t.Fatalf("member order changed anchor: %q, %v; want %q", orderedAnchor, err, anchor)
			}
			ok, err := VerifyAnchor(anchor, TypeIntent, vectorIssuer, jsontext.Value(canonical))
			if err != nil || !ok {
				t.Fatalf("canonical roundtrip = %v, %v; want true, nil", ok, err)
			}
			// Guaranteed semantic changes, never a coincidentally equal array.
			for _, changed := range []jsontext.Value{
				jsontext.Value(fmt.Sprintf(`{"z":%d,"😀":[true,null,%d],"a":{"b":%d,"a":"x"}}`, n+1, n, sample)),
				jsontext.Value(fmt.Sprintf(`{"z":%d,"😀":[%d,null,true],"a":{"b":%d,"a":"x"}}`, n, n, sample)),
			} {
				ok, err := VerifyAnchor(anchor, TypeIntent, vectorIssuer, changed)
				if err != nil || ok {
					t.Fatalf("tamper verification = %v, %v; want false, nil", ok, err)
				}
			}
		})
	}
}
