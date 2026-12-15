package generator

import (
	"fmt"
	"math"
	"math/rand/v2"
	"strings"

	"apifuzz/internal/model"
)

// boundaryGen mutates one field at a time to its edges while every other
// field stays valid.
type boundaryGen struct{}

func (boundaryGen) Name() model.Category { return model.CatBoundary }

func (boundaryGen) Generate(ep model.Endpoint, seed uint64) []model.FuzzCase {
	b := newBuilder(ep, model.CatBoundary, seed)
	params := validParams(ep, b.r)
	body := validBody(ep, b.r)

	var cases []model.FuzzCase
	for _, p := range ep.Params {
		for _, m := range boundaryMutations(p.Schema, p.In, b.r) {
			vals := cloneAnyMap(params)
			if vals == nil {
				vals = map[string]any{}
			}
			vals[p.Name] = m.value
			cases = append(cases, b.add(describe(p.Name, m), vals, asBody(body)))
		}
	}
	if ep.Body != nil {
		for _, name := range sortedKeys(ep.Body.Properties) {
			for _, m := range boundaryMutations(ep.Body.Properties[name], model.InBody, b.r) {
				obj := cloneAnyMap(body)
				if obj == nil {
					continue
				}
				obj[name] = m.value
				desc := describe(name, m)
				if m.raw != "" {
					cases = append(cases, b.add(desc, params, bodyWithRaw(obj, m.raw)))
				} else {
					cases = append(cases, b.add(desc, params, obj))
				}
			}
		}
	}
	return cases
}

// boundaryMutations lists the edge values for one field.
func boundaryMutations(s *model.Schema, in model.ParamLocation, r *rand.Rand) []mutation {
	if s == nil {
		return nil
	}
	switch s.Type {
	case "integer":
		out := bounds(s, func(f float64) any { return int64(f) })
		return append(out,
			mutation{label: "0", value: int64(0)},
			mutation{label: "-1", value: int64(-1)},
			mutation{label: "MaxInt64", value: int64(math.MaxInt64)},
			mutation{label: "MinInt64", value: int64(math.MinInt64)},
		)

	case "number":
		out := bounds(s, func(f float64) any { return f })
		out = append(out,
			mutation{label: "0", value: float64(0)},
			mutation{label: "-1", value: float64(-1)},
			mutation{label: "1e308", value: 1e308},
			mutation{label: "-1e308", value: -1e308},
		)
		if in == model.InBody {
			out = append(out,
				mutation{label: "NaN", value: rawSentinel, raw: "NaN"},
				mutation{label: "Infinity", value: rawSentinel, raw: "Infinity"},
			)
		}
		return out

	case "string":
		out := []mutation{
			{label: "empty", value: "", display: `""`},
			{label: "single char", value: "a", display: `"a"`},
		}
		if s.MaxLength != nil {
			n := *s.MaxLength
			out = append(out,
				mutation{label: "maxLength", value: strings.Repeat("a", n), display: fmt.Sprintf("%d chars", n)},
				mutation{label: "maxLength+1", value: strings.Repeat("a", n+1), display: fmt.Sprintf("%d chars", n+1)},
			)
		}
		return out

	case "array":
		item := ValidValue(s.Items, r)
		big := make([]any, 1000)
		for i := range big {
			big[i] = item
		}
		return []mutation{
			{label: "empty", value: []any{}, display: "0 items"},
			{label: "1000 items", value: big, display: "1000 items"},
		}
	}
	return nil
}

// bounds emits minimum-1, minimum, maximum, maximum+1 when declared.
func bounds(s *model.Schema, conv func(float64) any) []mutation {
	var out []mutation
	if s.Minimum != nil {
		mn := *s.Minimum
		out = append(out,
			mutation{label: "minimum-1", value: conv(mn - 1)},
			mutation{label: "minimum", value: conv(mn)},
		)
	}
	if s.Maximum != nil {
		mx := *s.Maximum
		out = append(out,
			mutation{label: "maximum", value: conv(mx)},
			mutation{label: "maximum+1", value: conv(mx + 1)},
		)
	}
	return out
}
