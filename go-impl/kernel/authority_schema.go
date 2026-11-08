package kernel

import (
	"fmt"
	"strings"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"mission-bound-authorization/core"
)

// authorityJSONSchema holds a compiled validator, not caller-selected policy.
// It neither explicitly retains the original schema bytes nor authenticates an
// artifact pin; binding reviewed source to an identity is deferred provisioning.
// Engine types stay private to this adapter.
type authorityJSONSchema struct {
	schema *jsonschema.Schema
}

// compileAuthoritySchema accepts one trusted, self-contained schema document.
// References may resolve within it (including embedded IDs) or to the library's
// bundled metaschemas. No filesystem or network loader is installed, even for
// $schema or a reference hidden in a nested subschema. This is not a registry.
// The host must bound schema/instance bytes and provision reviewed schemas:
// compilation and validation have no cancellation, CPU or memory budget here.
// Recursive schemas, combinators and exact rational arithmetic can be costly.
func compileAuthoritySchema(original string) (authorityJSONSchema, error) {
	document, err := decodeAuthoritySchemaJSON(original)
	if err != nil {
		return authorityJSONSchema{}, err
	}
	// A fresh compiler isolates each call's resource registry. Proposal and grant
	// validators can use different documents without sharing or replacing schemas.
	compiler := jsonschema.NewCompiler()
	compiler.DefaultDraft(jsonschema.Draft2020)
	compiler.UseLoader(nil)
	// Keep dialect-specific format behavior and content annotations; do not
	// enable optional assertions. Defaults never modify instances.
	// This fixed logical address is a resolution base, not schema content, a
	// digest or a global identity. Embedded $id values still resolve within this
	// document. A hierarchical base keeps unresolved relative refs distinct from
	// the root; the library resolves relative refs against opaque URNs as self.
	const location = "mission-schema:///authority.json"
	if err := compiler.AddResource(location, document); err != nil {
		return authorityJSONSchema{}, err
	}
	schema, err := compiler.Compile(location)
	if err != nil {
		return authorityJSONSchema{}, err
	}
	return authorityJSONSchema{schema: schema}, nil
}

func (s authorityJSONSchema) Validate(original string) error {
	if s.schema == nil {
		return fmt.Errorf("uncompiled authority schema")
	}
	instance, err := decodeAuthoritySchemaJSON(original)
	if err != nil {
		return err
	}
	return s.schema.Validate(instance)
}

func decodeAuthoritySchemaJSON(original string) (any, error) {
	// Reuse Go JSON v2 strict admission, but discard its binary64 value.
	// Validate exact original numbers via the library's json.Number decoder,
	// not int64 or rounded floats. JCS still uses the existing binary64 contract;
	// schema validity is not a statement that the commitment is injective.
	if _, err := core.ParseStrict([]byte(original)); err != nil {
		return nil, err
	}
	return jsonschema.UnmarshalJSON(strings.NewReader(original))
}
