package kernel

import (
	"fmt"
	"maps"
	"slices"
)

// Only these fields cross the discovery boundary. A schema describes one
// entry's structure. Membership, catalog rules and CEL can still refuse it.
type submissionTypeMetadata struct {
	Version     string         `json:"version"`
	Description string         `json:"description"`
	Schema      map[string]any `json:"schema"`
}

func (a *submissionAdmission) supportedTypes() []string {
	if a == nil {
		return nil
	}
	return slices.Sorted(maps.Keys(a.models))
}

func (a *submissionAdmission) metadata() (map[string]submissionTypeMetadata, error) {
	if a == nil || len(a.models) == 0 {
		return nil, fmt.Errorf("unconfigured submission admission")
	}
	result := make(map[string]submissionTypeMetadata, len(a.models))
	for typ, model := range a.models {
		// Decode fresh nested maps and arrays from the exact compiled source.
		// Keep schema numbers exact, including integers beyond binary64.
		doc, err := decodeAuthoritySchemaJSON(model.publicSchema)
		if err != nil {
			return nil, fmt.Errorf("submission metadata for %q: %w", typ, err)
		}
		schema, ok := doc.(map[string]any)
		if !ok {
			// A boolean JSON Schema needs an object carrier for discovery.
			schema = map[string]any{"allOf": []any{doc}}
		}
		result[typ] = submissionTypeMetadata{model.version, model.description, schema}
	}
	return result, nil
}
