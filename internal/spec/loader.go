// Package spec loads OpenAPI documents and turns their operations into the
// simplified model.Endpoint representation used by the rest of apifuzz.
package spec

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"apifuzz/internal/model"

	"github.com/getkin/kin-openapi/openapi3"
)

// maxSchemaDepth bounds schema conversion so recursive schemas cannot make
// convertSchema recurse forever.
const maxSchemaDepth = 8

// Load reads an OpenAPI 3.x document from path (YAML or JSON), validates it,
// and returns one model.Endpoint per path+operation.
func Load(path string) ([]model.Endpoint, error) {
	loader := openapi3.NewLoader()
	loader.IsExternalRefsAllowed = false

	doc, err := loader.LoadFromFile(path)
	if err != nil {
		return nil, fmt.Errorf("load OpenAPI spec %q: %w", path, err)
	}
	if err := doc.Validate(context.Background()); err != nil {
		return nil, fmt.Errorf("validate OpenAPI spec %q: %w", path, err)
	}

	endpoints := make([]model.Endpoint, 0)
	for _, pathTemplate := range doc.Paths.Keys() {
		item := doc.Paths.Value(pathTemplate)
		if item == nil {
			continue
		}
		for method, op := range item.Operations() {
			if op == nil {
				continue
			}
			ep := model.Endpoint{
				Method:      strings.ToUpper(method),
				Path:        pathTemplate,
				OperationID: op.OperationID,
				Params:      mergeParams(item.Parameters, op.Parameters),
			}
			ep.Body, ep.ContentType = requestBody(op.RequestBody)
			endpoints = append(endpoints, ep)
		}
	}

	sort.Slice(endpoints, func(i, j int) bool {
		if endpoints[i].Path != endpoints[j].Path {
			return endpoints[i].Path < endpoints[j].Path
		}
		return endpoints[i].Method < endpoints[j].Method
	})

	return endpoints, nil
}

// mergeParams combines path-level and operation-level parameters. Operation
// parameters override path-level ones with the same name+in. The result keeps
// path-level ordering, then appends operation-only parameters.
func mergeParams(pathParams, opParams openapi3.Parameters) []model.Param {
	byKey := make(map[string]*openapi3.Parameter, len(opParams))
	for _, ref := range opParams {
		if ref == nil || ref.Value == nil {
			continue
		}
		byKey[paramKey(ref.Value.Name, ref.Value.In)] = ref.Value
	}

	params := make([]model.Param, 0, len(pathParams)+len(opParams))
	seen := make(map[string]struct{}, len(pathParams)+len(opParams))

	appendParam := func(p *openapi3.Parameter) {
		if p == nil {
			return
		}
		key := paramKey(p.Name, p.In)
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}

		loc, ok := paramLocation(p.In)
		if !ok {
			return
		}
		schema := convertSchema(p.Schema)
		if schema == nil {
			schema = &model.Schema{}
		}
		params = append(params, model.Param{
			Name:     p.Name,
			In:       loc,
			Required: p.Required,
			Schema:   schema,
		})
	}

	for _, ref := range pathParams {
		if ref == nil || ref.Value == nil {
			continue
		}
		if override, ok := byKey[paramKey(ref.Value.Name, ref.Value.In)]; ok {
			appendParam(override)
			continue
		}
		appendParam(ref.Value)
	}
	for _, ref := range opParams {
		if ref == nil {
			continue
		}
		appendParam(ref.Value)
	}

	return params
}

func paramKey(name, in string) string {
	return in + "\x00" + name
}

func paramLocation(in string) (model.ParamLocation, bool) {
	switch in {
	case openapi3.ParameterInPath:
		return model.InPath, true
	case openapi3.ParameterInQuery:
		return model.InQuery, true
	case openapi3.ParameterInHeader:
		return model.InHeader, true
	default:
		// Cookie parameters are intentionally skipped.
		return "", false
	}
}

// requestBody converts an operation request body. JSON content wins; any
// other declared content type is treated as binary data.
func requestBody(ref *openapi3.RequestBodyRef) (*model.Schema, string) {
	if ref == nil || ref.Value == nil {
		return nil, ""
	}
	content := ref.Value.Content

	if media, ok := content["application/json"]; ok {
		var schema *model.Schema
		if media != nil {
			schema = convertSchema(media.Schema)
		}
		if schema == nil {
			schema = &model.Schema{}
		}
		return schema, "application/json"
	}

	if len(content) == 0 {
		return nil, ""
	}
	contentTypes := make([]string, 0, len(content))
	for contentType := range content {
		contentTypes = append(contentTypes, contentType)
	}
	sort.Strings(contentTypes)

	return &model.Schema{Type: "string", Format: "binary"}, contentTypes[0]
}

// convertSchema resolves refs and maps an OpenAPI schema onto model.Schema.
// It returns nil for a nil schema.
func convertSchema(ref *openapi3.SchemaRef) *model.Schema {
	return convertSchemaDepth(ref, 0)
}

func convertSchemaDepth(ref *openapi3.SchemaRef, depth int) *model.Schema {
	if ref == nil || ref.Value == nil {
		return nil
	}
	if depth >= maxSchemaDepth {
		// Recursive reference or pathologically deep schema: stop here.
		return &model.Schema{}
	}

	src := ref.Value
	out := &model.Schema{
		Format: src.Format,
	}

	if src.Type != nil && len(*src.Type) > 0 {
		out.Type = (*src.Type)[0]
	}
	if src.Min != nil {
		minimum := *src.Min
		out.Minimum = &minimum
	}
	if src.Max != nil {
		maximum := *src.Max
		out.Maximum = &maximum
	}
	if src.MinLength != 0 {
		minLength := int(src.MinLength)
		out.MinLength = &minLength
	}
	if src.MaxLength != nil {
		maxLength := int(*src.MaxLength)
		out.MaxLength = &maxLength
	}
	if len(src.Enum) > 0 {
		out.Enum = append([]any(nil), src.Enum...)
	}
	if src.Items != nil {
		out.Items = convertSchemaDepth(src.Items, depth+1)
	}
	if len(src.Properties) > 0 {
		out.Properties = make(map[string]*model.Schema, len(src.Properties))
		for name, prop := range src.Properties {
			out.Properties[name] = convertSchemaDepth(prop, depth+1)
		}
	}
	if len(src.Required) > 0 {
		out.Required = append([]string(nil), src.Required...)
	}

	return out
}
