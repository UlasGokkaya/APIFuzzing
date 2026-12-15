package generator

import "apifuzz/internal/model"

// typeGen replaces one field at a time with a value of the wrong JSON type.
type typeGen struct{}

func (typeGen) Name() model.Category { return model.CatType }

func (typeGen) Generate(ep model.Endpoint, seed uint64) []model.FuzzCase {
	b := newBuilder(ep, model.CatType, seed)
	params := validParams(ep, b.r)
	body := validBody(ep, b.r)

	var cases []model.FuzzCase
	for _, p := range ep.Params {
		for _, m := range typeMutations(p.Schema) {
			vals := cloneAnyMap(params)
			if vals == nil {
				vals = map[string]any{}
			}
			vals[p.Name] = m.value
			cases = append(cases, b.add(describe(p.Name, m), vals, asBody(body)))
		}
	}
	if ep.Body != nil {
		if len(ep.Body.Properties) > 0 {
			for _, name := range sortedKeys(ep.Body.Properties) {
				for _, m := range typeMutations(ep.Body.Properties[name]) {
					obj := cloneAnyMap(body)
					if obj == nil {
						continue
					}
					obj[name] = m.value
					cases = append(cases, b.add(describe(name, m), params, obj))
				}
			}
		} else {
			for _, m := range typeMutations(ep.Body) {
				cases = append(cases, b.add(describe("body", m), params, m.value))
			}
		}
	}
	return cases
}

// typeMutations lists every wrong JSON type for s, skipping the correct one.
// "number" is skipped for both integer and number schemas.
func typeMutations(s *model.Schema) []mutation {
	if s == nil {
		return nil
	}
	correct := s.Type
	var out []mutation
	if correct != "string" {
		out = append(out, mutation{label: "type string", value: "x", display: `"x"`})
	}
	if correct != "number" && correct != "integer" {
		out = append(out, mutation{label: "type number", value: 123.5, display: "123.5"})
	}
	if correct != "boolean" {
		out = append(out, mutation{label: "type boolean", value: true, display: "true"})
	}
	out = append(out, mutation{label: "type null", value: nil, display: "null"})
	if correct != "array" {
		out = append(out, mutation{label: "type array", value: []any{"x"}, display: `["x"]`})
	}
	if correct != "object" {
		out = append(out, mutation{label: "type object", value: map[string]any{"x": 1}, display: `{"x":1}`})
	}
	return out
}
