package generator

import (
	"encoding/json"
	"strings"

	"apifuzz/internal/model"
)

// malformedGen breaks JSON bodies syntactically and structurally. It only
// applies to endpoints that declare a JSON request body.
type malformedGen struct{}

func (malformedGen) Name() model.Category { return model.CatMalformed }

func (malformedGen) Generate(ep model.Endpoint, seed uint64) []model.FuzzCase {
	if ep.Body == nil || !isJSONContentType(ep.ContentType) {
		return nil
	}
	b := newBuilder(ep, model.CatMalformed, seed)
	params := validParams(ep, b.r)
	bodyVal := ValidValue(ep.Body, b.r)
	valid, err := json.Marshal(bodyVal)
	if err != nil {
		return nil
	}
	bodyMap, _ := bodyVal.(map[string]any)

	var cases []model.FuzzCase
	add := func(desc string, raw []byte) {
		cases = append(cases, b.add(desc, params, raw))
	}

	add("truncated JSON", valid[:len(valid)/2])
	add("trailing comma", trailingComma(valid))
	add("unquoted key", unquotedKey(valid))
	add("single quotes", []byte(strings.ReplaceAll(string(valid), `"`, `'`)))
	add("empty body", []byte{})
	add("literal null", []byte("null"))
	add("JSON array instead of object", append(append([]byte("["), valid...), ']'))

	if bodyMap != nil {
		for _, req := range ep.Body.Required {
			obj := cloneAnyMap(bodyMap)
			delete(obj, req)
			raw, err := json.Marshal(obj)
			if err != nil {
				continue
			}
			add("missing required field "+req, raw)
		}

		extra := cloneAnyMap(bodyMap)
		extra["__unknown__"] = "x"
		if raw, err := json.Marshal(extra); err == nil {
			add("extra unknown field", raw)
		}

		keys := sortedKeys(ep.Body.Properties)
		if len(keys) == 0 {
			keys = sortedKeys(bodyMap)
		}
		if len(keys) > 0 {
			key := keys[0]
			add("duplicate key "+key, duplicateKey(valid, key, bodyMap[key]))
		}
	}

	cases = append(cases, b.addWith("Content-Type text/plain with valid body", params, valid,
		map[string]string{"Content-Type": "text/plain"}))

	depth := strings.Repeat("[", 10000) + strings.Repeat("]", 10000)
	add("nesting depth 10000", []byte(depth))

	return cases
}

// isJSONContentType reports whether a declared body content type is JSON.
func isJSONContentType(ct string) bool {
	ct = strings.ToLower(ct)
	return ct == "" || strings.Contains(ct, "json")
}

// trailingComma turns the final "}" into ",}".
func trailingComma(raw []byte) []byte {
	if len(raw) == 0 || raw[len(raw)-1] != '}' {
		return raw
	}
	out := make([]byte, 0, len(raw)+1)
	out = append(out, raw[:len(raw)-1]...)
	return append(out, ',', '}')
}

// unquotedKey removes the quotes around the first object key.
func unquotedKey(raw []byte) []byte {
	s := string(raw)
	i := strings.Index(s, `"`)
	if i < 0 {
		return raw
	}
	j := strings.Index(s[i+1:], `"`)
	if j < 0 {
		return raw
	}
	return []byte(s[:i] + s[i+1:i+1+j] + s[i+j+2:])
}

// duplicateKey prepends a second occurrence of key to the JSON object.
func duplicateKey(raw []byte, key string, val any) []byte {
	if len(raw) == 0 || raw[0] != '{' {
		return raw
	}
	encoded, err := json.Marshal(val)
	if err != nil {
		return raw
	}
	out := []byte(`{"` + key + `":` + string(encoded) + `,`)
	return append(out, raw[1:]...)
}
