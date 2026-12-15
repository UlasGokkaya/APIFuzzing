// Package generator turns model.Endpoint descriptions into concrete fuzz
// cases. Every generator is deterministic for a given seed: the same endpoint
// and seed always produce byte-identical cases.
package generator

import (
	"bytes"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"math"
	"math/rand/v2"
	"net/url"
	"sort"
	"strings"

	"apifuzz/internal/model"
)

// rawSentinel is marshaled as a quoted string and then replaced with a raw
// JSON token (NaN, Infinity, a 400-digit literal, ...) by bodyWithRaw.
const rawSentinel = "__APIFUZZ_RAW__"

// fnv64 hashes s with FNV-1a; it selects the per-endpoint PCG stream.
func fnv64(s string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(s))
	return h.Sum64()
}

// newRand builds the deterministic rand source for one endpoint+category.
func newRand(ep model.Endpoint, cat model.Category, seed uint64) *rand.Rand {
	return rand.New(rand.NewPCG(seed, fnv64(ep.Key()+string(cat))))
}

// ValidValue returns a value that conforms to s: bounds, lengths, enum,
// nested objects and arrays are respected. A nil schema yields "x".
func ValidValue(s *model.Schema, r *rand.Rand) any {
	if s == nil {
		return "x"
	}
	if len(s.Enum) > 0 {
		return s.Enum[r.IntN(len(s.Enum))]
	}

	typ := s.Type
	if typ == "" {
		switch {
		case s.Properties != nil:
			typ = "object"
		case s.Items != nil:
			typ = "array"
		}
	}

	switch typ {
	case "string":
		if s.Format == "email" {
			return "a@b.co"
		}
		lo := 0
		if s.MinLength != nil {
			lo = *s.MinLength
		}
		if lo < 0 {
			lo = 0
		}
		hi := lo + 8
		if s.MaxLength != nil {
			hi = *s.MaxLength
		}
		if hi < lo {
			hi = lo
		}
		n := lo
		if hi > lo {
			n += r.IntN(hi - lo + 1)
		}
		return strings.Repeat("a", n)

	case "integer":
		lo, hi := int64(0), int64(100)
		if s.Minimum != nil {
			lo = int64(*s.Minimum)
		}
		if s.Maximum != nil {
			hi = int64(*s.Maximum)
		}
		if hi < lo {
			lo = hi
		}
		if hi == lo {
			return lo
		}
		span := hi - lo
		if span == math.MaxInt64 {
			return lo
		}
		return lo + r.Int64N(span+1)

	case "number":
		lo, hi := 0.0, 100.0
		if s.Minimum != nil {
			lo = *s.Minimum
		}
		if s.Maximum != nil {
			hi = *s.Maximum
		}
		if hi < lo {
			lo = hi
		}
		if hi == lo {
			return lo
		}
		return lo + r.Float64()*(hi-lo)

	case "boolean":
		return r.IntN(2) == 1

	case "array":
		n := 1 + r.IntN(3)
		items := make([]any, n)
		for i := range items {
			items[i] = ValidValue(s.Items, r)
		}
		return items

	case "object":
		out := make(map[string]any, len(s.Properties)+len(s.Required))
		for _, name := range sortedKeys(s.Properties) {
			out[name] = ValidValue(s.Properties[name], r)
		}
		for _, name := range s.Required {
			if _, ok := out[name]; !ok {
				out[name] = "x"
			}
		}
		return out

	default:
		return "x"
	}
}

// builder materializes FuzzCases for one endpoint and category.
type builder struct {
	ep  model.Endpoint
	cat model.Category
	r   *rand.Rand
	n   int
}

func newBuilder(ep model.Endpoint, cat model.Category, seed uint64) *builder {
	return &builder{ep: ep, cat: cat, r: newRand(ep, cat, seed)}
}

// add materializes one case. params maps param name -> value; body is a Go
// value to JSON-marshal, raw []byte, or nil for no body.
func (b *builder) add(desc string, params map[string]any, body any) model.FuzzCase {
	return b.addWith(desc, params, body, nil)
}

// addWith is add with header overrides (e.g. a bogus Content-Type).
func (b *builder) addWith(desc string, params map[string]any, body any, override map[string]string) model.FuzzCase {
	c := model.FuzzCase{
		ID:          fmt.Sprintf("%s#%s#%d", b.ep.Key(), b.cat, b.n),
		Endpoint:    b.ep.Key(),
		Category:    b.cat,
		Description: desc,
		Method:      b.ep.Method,
		Path:        b.buildPath(params),
	}
	b.n++

	if q := b.values(params, model.InQuery); len(q) > 0 {
		c.Query = q
	}

	headers := b.values(params, model.InHeader)
	if body != nil {
		switch raw := body.(type) {
		case []byte:
			c.Body = raw
		default:
			if encoded, err := json.Marshal(body); err == nil {
				c.Body = encoded
			}
		}
		if b.ep.ContentType != "" {
			if headers == nil {
				headers = make(map[string]string, 1)
			}
			headers["Content-Type"] = b.ep.ContentType
		}
	}
	for k, v := range override {
		if headers == nil {
			headers = make(map[string]string, len(override))
		}
		headers[k] = v
	}
	if len(headers) > 0 {
		c.Headers = headers
	}
	return c
}

// buildPath fills {name} placeholders with URL-escaped path params. Unknown
// placeholders become "x" so no template syntax leaks into the request.
func (b *builder) buildPath(params map[string]any) string {
	path := b.ep.Path
	for _, p := range b.ep.Params {
		if p.In != model.InPath {
			continue
		}
		v, ok := params[p.Name]
		if !ok {
			v = ValidValue(p.Schema, b.r)
		}
		path = strings.ReplaceAll(path, "{"+p.Name+"}", url.PathEscape(fmt.Sprint(v)))
	}
	for {
		i := strings.IndexByte(path, '{')
		if i < 0 {
			return path
		}
		j := strings.IndexByte(path[i:], '}')
		if j < 0 {
			return path[:i] + "x"
		}
		path = path[:i] + "x" + path[i+j+1:]
	}
}

// values renders the params in one location as strings.
func (b *builder) values(params map[string]any, in model.ParamLocation) map[string]string {
	var out map[string]string
	for _, p := range b.ep.Params {
		if p.In != in {
			continue
		}
		v, ok := params[p.Name]
		if !ok {
			continue
		}
		if out == nil {
			out = make(map[string]string, len(b.ep.Params))
		}
		out[p.Name] = fmt.Sprint(v)
	}
	return out
}

// validParams builds a fully valid value for every declared param.
func validParams(ep model.Endpoint, r *rand.Rand) map[string]any {
	if len(ep.Params) == 0 {
		return nil
	}
	out := make(map[string]any, len(ep.Params))
	for _, p := range ep.Params {
		out[p.Name] = ValidValue(p.Schema, r)
	}
	return out
}

// validBody builds a fully valid JSON body as a property map, or nil when
// the body is absent or not an object.
func validBody(ep model.Endpoint, r *rand.Rand) map[string]any {
	if ep.Body == nil {
		return nil
	}
	out, _ := ValidValue(ep.Body, r).(map[string]any)
	return out
}

// asBody converts a body property map to an `any` body argument, turning a
// nil map into a nil interface so no body is attached.
func asBody(m map[string]any) any {
	if m == nil {
		return nil
	}
	return m
}

// bodyWithRaw marshals body and substitutes rawSentinel with a raw token.
func bodyWithRaw(body map[string]any, raw string) []byte {
	encoded, err := json.Marshal(body)
	if err != nil {
		return nil
	}
	return bytes.ReplaceAll(encoded, []byte(`"`+rawSentinel+`"`), []byte(raw))
}

// mutation is one candidate value for a single field.
type mutation struct {
	label   string // e.g. "maximum+1"
	value   any
	raw     string // raw JSON token substituted after marshaling
	display string // description rendering; defaults to the value
}

// describe renders "name = label (value)".
func describe(name string, m mutation) string {
	d := m.display
	if d == "" {
		if m.raw != "" {
			d = m.raw
		} else {
			d = fmt.Sprint(m.value)
		}
	}
	return fmt.Sprintf("%s = %s (%s)", name, m.label, d)
}

// sortedKeys returns map keys in sorted order so iteration is deterministic.
func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// cloneAnyMap shallow-copies m; nil stays nil.
func cloneAnyMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// All returns the generator set in execution order.
func All() []model.Generator {
	return []model.Generator{
		validGen{},
		boundaryGen{},
		typeGen{},
		malformedGen{},
		overflowGen{},
	}
}

// GenerateAll produces every case for every endpoint, deterministically.
func GenerateAll(eps []model.Endpoint, seed uint64) []model.FuzzCase {
	out := make([]model.FuzzCase, 0, len(eps)*16)
	for _, ep := range eps {
		for _, g := range All() {
			out = append(out, g.Generate(ep, seed)...)
		}
	}
	return out
}
