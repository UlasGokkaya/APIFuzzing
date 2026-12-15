package generator

import (
	"fmt"
	"strings"

	"apifuzz/internal/model"
)

// overflowGen pushes oversized and hostile strings into every string field,
// and oversized numeric literals into every integer/number field.
type overflowGen struct{}

func (overflowGen) Name() model.Category { return model.CatOverflow }

func (overflowGen) Generate(ep model.Endpoint, seed uint64) []model.FuzzCase {
	b := newBuilder(ep, model.CatOverflow, seed)
	params := validParams(ep, b.r)
	body := validBody(ep, b.r)

	var cases []model.FuzzCase
	for _, p := range ep.Params {
		for _, m := range overflowMutations(p.Schema, p.In) {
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
			for _, m := range overflowMutations(ep.Body.Properties[name], model.InBody) {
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

// overflowMutations lists hostile values for one field.
func overflowMutations(s *model.Schema, in model.ParamLocation) []mutation {
	if s == nil {
		return nil
	}
	switch s.Type {
	case "string":
		// Bodies get 1 MiB. URLs must stay under typical server header limits
		// (Go's default is 1 MiB, many proxies use 8-64 KiB), otherwise the
		// request is rejected with 431 before reaching handler logic.
		size, label := 1<<20, "1MiB string"
		switch in {
		case model.InPath:
			size, label = 8<<10, "8KiB string"
		case model.InQuery, model.InHeader:
			size, label = 64<<10, "64KiB string"
		}
		return []mutation{
			{label: label, value: strings.Repeat("A", size), display: fmt.Sprintf("%d bytes", size)},
			{label: "unicode/emoji/RTL", value: "héllo 😀 שלום مرحبا \u202e\u202c", display: "mixed scripts"},
			{label: "NUL byte", value: "a\x00b", display: `a\x00b`},
			{label: "format string", value: "%s%s%n%x"},
			{label: "path traversal", value: "../../../../etc/passwd"},
			{label: "SQL injection", value: "' OR '1'='1"},
		}

	case "integer", "number":
		digits := strings.Repeat("9", 400)
		if in == model.InBody {
			return []mutation{
				{label: "400-digit integer", value: rawSentinel, raw: digits, display: "400 digits"},
			}
		}
		return []mutation{
			{label: "400-digit integer", value: digits, display: "400 digits"},
		}
	}
	return nil
}
