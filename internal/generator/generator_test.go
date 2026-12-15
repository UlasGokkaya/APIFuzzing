package generator

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"reflect"
	"strings"
	"testing"

	"apifuzz/internal/model"
)

func ptrF(v float64) *float64 { return &v }
func ptrI(v int) *int         { return &v }

// usersEndpoint: POST /users with a JSON object body.
func usersEndpoint() model.Endpoint {
	return model.Endpoint{
		Method:      "POST",
		Path:        "/users",
		ContentType: "application/json",
		Body: &model.Schema{
			Type: "object",
			Properties: map[string]*model.Schema{
				"name":  {Type: "string", MaxLength: ptrI(64)},
				"age":   {Type: "integer", Minimum: ptrF(0), Maximum: ptrF(150)},
				"email": {Type: "string", Format: "email"},
			},
			Required: []string{"name", "age"},
		},
	}
}

// itemsEndpoint: GET /items/{id} with an integer path param.
func itemsEndpoint() model.Endpoint {
	return model.Endpoint{
		Method: "GET",
		Path:   "/items/{id}",
		Params: []model.Param{
			{Name: "id", In: model.InPath, Required: true, Schema: &model.Schema{Type: "integer"}},
		},
	}
}

func fixtures() []model.Endpoint {
	return []model.Endpoint{usersEndpoint(), itemsEndpoint()}
}

func TestGenerateAllDeterministic(t *testing.T) {
	a := GenerateAll(fixtures(), 12345)
	b := GenerateAll(fixtures(), 12345)
	if len(a) == 0 {
		t.Fatal("no cases generated")
	}
	if !reflect.DeepEqual(a, b) {
		t.Fatalf("same seed produced different output (%d vs %d cases)", len(a), len(b))
	}
	// Sanity: repeated runs inside a generator also match.
	for _, ep := range fixtures() {
		for _, g := range All() {
			if !reflect.DeepEqual(g.Generate(ep, 99), g.Generate(ep, 99)) {
				t.Fatalf("%s %s not deterministic", ep.Key(), g.Name())
			}
		}
	}
}

func TestCaseIDsUniqueAndPathsFilled(t *testing.T) {
	seen := make(map[string]struct{})
	for _, c := range GenerateAll(fixtures(), 7) {
		if _, dup := seen[c.ID]; dup {
			t.Fatalf("duplicate case ID %q", c.ID)
		}
		seen[c.ID] = struct{}{}

		wantPrefix := fmt.Sprintf("%s#%s#", c.Endpoint, c.Category)
		if !strings.HasPrefix(c.ID, wantPrefix) {
			t.Errorf("case %q: ID does not start with %q", c.ID, wantPrefix)
		}
		if strings.Contains(c.Path, "{") {
			t.Errorf("case %q: path still has placeholder: %q", c.ID, c.Path)
		}
		if c.Description == "" {
			t.Errorf("case %q: empty description", c.ID)
		}
	}
}

func TestBoundaryAgeMaxPlusOne(t *testing.T) {
	var cases []model.FuzzCase
	for _, c := range GenerateAll(fixtures(), 7) {
		if c.Endpoint == "POST /users" && c.Category == model.CatBoundary {
			cases = append(cases, c)
		}
	}
	if len(cases) == 0 {
		t.Fatal("no boundary cases for POST /users")
	}
	found := false
	for _, c := range cases {
		if !strings.Contains(c.Description, "maximum+1") {
			continue
		}
		var body map[string]any
		if err := json.Unmarshal(c.Body, &body); err != nil {
			continue
		}
		if age, ok := body["age"].(float64); ok && age == 151 {
			found = true
			if c.Description != "age = maximum+1 (151)" {
				t.Errorf("unexpected description %q", c.Description)
			}
		}
	}
	if !found {
		t.Fatal("no boundary case with body age 151")
	}
}

func TestMalformedInvalids(t *testing.T) {
	cases := GenerateAll([]model.Endpoint{usersEndpoint()}, 7)

	var truncated []model.FuzzCase
	for _, c := range cases {
		if c.Category == model.CatMalformed && strings.Contains(c.Description, "truncated") {
			truncated = append(truncated, c)
		}
	}
	if len(truncated) == 0 {
		t.Fatal("no truncated JSON case")
	}
	for _, c := range truncated {
		if json.Valid(c.Body) {
			t.Errorf("truncated case %q body is valid JSON: %s", c.ID, c.Body)
		}
	}

	missingChecked := map[string]bool{}
	for _, c := range cases {
		if c.Category != model.CatMalformed {
			continue
		}
		for _, field := range []string{"name", "age"} {
			if !strings.Contains(c.Description, "missing required field "+field) {
				continue
			}
			var body map[string]any
			if err := json.Unmarshal(c.Body, &body); err != nil {
				t.Fatalf("case %q body does not unmarshal: %v", c.ID, err)
			}
			if _, present := body[field]; present {
				t.Errorf("case %q body still has required field %q", c.ID, field)
			}
			missingChecked[field] = true
		}
	}
	for _, field := range []string{"name", "age"} {
		if !missingChecked[field] {
			t.Errorf("no missing-required case for %q", field)
		}
	}
}

func TestValidBodyMalformedExcluded(t *testing.T) {
	for _, c := range GenerateAll([]model.Endpoint{itemsEndpoint()}, 7) {
		if c.Category == model.CatMalformed {
			t.Errorf("GET /items/{id} has no body yet got malformed case %q", c.ID)
		}
		if len(c.Body) != 0 {
			t.Errorf("GET /items/{id} case %q unexpectedly has body %s", c.ID, c.Body)
		}
	}
}

func TestValidCaseMaterialization(t *testing.T) {
	for _, c := range GenerateAll(fixtures(), 3) {
		if c.Category != model.CatValid {
			continue
		}
		switch c.Endpoint {
		case "POST /users":
			if got := c.Headers["Content-Type"]; got != "application/json" {
				t.Errorf("POST /users valid Content-Type = %q", got)
			}
			var body map[string]any
			if err := json.Unmarshal(c.Body, &body); err != nil {
				t.Fatalf("valid body does not unmarshal: %v", err)
			}
			if body["email"] != "a@b.co" {
				t.Errorf("valid email = %v, want a@b.co", body["email"])
			}
		case "GET /items/{id}":
			if !strings.HasPrefix(c.Path, "/items/") || strings.ContainsAny(c.Path, "{}") {
				t.Errorf("valid items path = %q", c.Path)
			}
		}
	}
}

func TestValidValueRespectsBounds(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	minI, maxI := 0.0, 150.0
	minN, maxN := -1.5, 2.5
	minS, maxS := 3, 10

	cases := []struct {
		name   string
		schema *model.Schema
		check  func(any) error
	}{
		{
			name:   "nil schema",
			schema: nil,
			check: func(v any) error {
				if v != "x" {
					return fmt.Errorf("got %v, want x", v)
				}
				return nil
			},
		},
		{
			name:   "integer bounds",
			schema: &model.Schema{Type: "integer", Minimum: &minI, Maximum: &maxI},
			check: func(v any) error {
				n, ok := v.(int64)
				if !ok {
					return fmt.Errorf("type %T", v)
				}
				if n < 0 || n > 150 {
					return fmt.Errorf("out of bounds: %d", n)
				}
				return nil
			},
		},
		{
			name:   "number bounds",
			schema: &model.Schema{Type: "number", Minimum: &minN, Maximum: &maxN},
			check: func(v any) error {
				f, ok := v.(float64)
				if !ok {
					return fmt.Errorf("type %T", v)
				}
				if f < -1.5 || f > 2.5 {
					return fmt.Errorf("out of bounds: %v", f)
				}
				return nil
			},
		},
		{
			name:   "string length",
			schema: &model.Schema{Type: "string", MinLength: &minS, MaxLength: &maxS},
			check: func(v any) error {
				s, ok := v.(string)
				if !ok {
					return fmt.Errorf("type %T", v)
				}
				if len(s) < 3 || len(s) > 10 {
					return fmt.Errorf("length %d out of [3,10]", len(s))
				}
				return nil
			},
		},
		{
			name:   "enum",
			schema: &model.Schema{Type: "string", Enum: []any{"red", "green"}},
			check: func(v any) error {
				if v != "red" && v != "green" {
					return fmt.Errorf("not in enum: %v", v)
				}
				return nil
			},
		},
		{
			name: "array items",
			schema: &model.Schema{
				Type:  "array",
				Items: &model.Schema{Type: "integer", Minimum: &minI, Maximum: &maxI},
			},
			check: func(v any) error {
				arr, ok := v.([]any)
				if !ok {
					return fmt.Errorf("type %T", v)
				}
				if len(arr) < 1 || len(arr) > 3 {
					return fmt.Errorf("array len %d outside 1..3", len(arr))
				}
				for _, it := range arr {
					n, ok := it.(int64)
					if !ok || n < 0 || n > 150 {
						return fmt.Errorf("bad item %v", it)
					}
				}
				return nil
			},
		},
		{
			name: "nested object",
			schema: &model.Schema{
				Type: "object",
				Properties: map[string]*model.Schema{
					"user": {
						Type:     "object",
						Required: []string{"name"},
						Properties: map[string]*model.Schema{
							"name": {Type: "string", MaxLength: ptrI(5)},
							"age":  {Type: "integer", Minimum: &minI, Maximum: &maxI},
						},
					},
				},
				Required: []string{"user"},
			},
			check: func(v any) error {
				obj, ok := v.(map[string]any)
				if !ok {
					return fmt.Errorf("type %T", v)
				}
				user, ok := obj["user"].(map[string]any)
				if !ok {
					return fmt.Errorf("missing nested user")
				}
				name, ok := user["name"].(string)
				if !ok || len(name) > 5 {
					return fmt.Errorf("bad nested name %v", user["name"])
				}
				if age, ok := user["age"].(int64); !ok || age < 0 || age > 150 {
					return fmt.Errorf("bad nested age %v", user["age"])
				}
				return nil
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for i := 0; i < 200; i++ {
				v := ValidValue(tc.schema, r)
				if err := tc.check(v); err != nil {
					t.Fatalf("iteration %d: %v", i, err)
				}
			}
		})
	}
}
