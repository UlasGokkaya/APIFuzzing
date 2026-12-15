package spec

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"apifuzz/internal/model"
)

func TestLoadPetstore(t *testing.T) {
	endpoints, err := Load("testdata/petstore.yaml")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	gotKeys := make([]string, 0, len(endpoints))
	for _, ep := range endpoints {
		gotKeys = append(gotKeys, ep.Key())
	}
	wantKeys := []string{
		"GET /pets/{petId}",
		"POST /pets/{petId}",
		"POST /upload",
	}
	if !reflect.DeepEqual(gotKeys, wantKeys) {
		t.Fatalf("endpoint order = %v, want %v", gotKeys, wantKeys)
	}

	getPet := findEndpoint(t, endpoints, "GET", "/pets/{petId}")
	if getPet.OperationID != "getPet" {
		t.Errorf("GET /pets/{petId} operationId = %q, want getPet", getPet.OperationID)
	}

	petID := findParam(t, getPet, "petId", model.InPath)
	if !petID.Required {
		t.Error("petId is not required")
	}
	if petID.Schema == nil || petID.Schema.Type != "integer" || petID.Schema.Format != "int64" {
		t.Fatalf("petId schema = %+v, want integer/int64", petID.Schema)
	}
	checkFloat(t, "petId.minimum", petID.Schema.Minimum, 1)

	// The operation-level limit overrides the path-level one.
	limit := findParam(t, getPet, "limit", model.InQuery)
	checkFloat(t, "GET limit.minimum", limit.Schema.Minimum, 1)
	checkFloat(t, "GET limit.maximum", limit.Schema.Maximum, 100)

	// The path-level header parameter is inherited.
	header := findParam(t, getPet, "X-Request-Id", model.InHeader)
	if header.Schema == nil || header.Schema.Type != "string" {
		t.Fatalf("X-Request-Id schema = %+v, want string", header.Schema)
	}

	createPet := findEndpoint(t, endpoints, "POST", "/pets/{petId}")
	if createPet.ContentType != "application/json" {
		t.Errorf("POST content type = %q, want application/json", createPet.ContentType)
	}
	if createPet.Body == nil {
		t.Fatal("POST body is nil")
	}
	if createPet.Body.Type != "object" {
		t.Errorf("POST body type = %q, want object", createPet.Body.Type)
	}
	if !reflect.DeepEqual(createPet.Body.Required, []string{"name", "tags"}) {
		t.Errorf("POST body required = %v, want [name tags]", createPet.Body.Required)
	}

	name := createPet.Body.Properties["name"]
	if name == nil || name.Type != "string" {
		t.Fatalf("body.name = %+v, want string", name)
	}
	checkInt(t, "name.minLength", name.MinLength, 1)
	checkInt(t, "name.maxLength", name.MaxLength, 32)

	tags := createPet.Body.Properties["tags"]
	if tags == nil || tags.Type != "array" || tags.Items == nil || tags.Items.Type != "string" {
		t.Fatalf("body.tags = %+v, want array of string", tags)
	}

	owner := createPet.Body.Properties["owner"]
	if owner == nil || owner.Type != "object" {
		t.Fatalf("body.owner = %+v, want object", owner)
	}
	if !reflect.DeepEqual(owner.Required, []string{"id"}) {
		t.Errorf("body.owner.required = %v, want [id]", owner.Required)
	}
	ownerID := owner.Properties["id"]
	if ownerID == nil || ownerID.Type != "integer" || ownerID.Format != "int64" {
		t.Fatalf("body.owner.id = %+v, want integer/int64", ownerID)
	}

	// POST inherits the path-level limit untouched by the GET override.
	postLimit := findParam(t, createPet, "limit", model.InQuery)
	if postLimit.Schema.Maximum != nil {
		t.Errorf("POST limit.maximum = %v, want nil", *postLimit.Schema.Maximum)
	}

	upload := findEndpoint(t, endpoints, "POST", "/upload")
	if upload.ContentType != "application/octet-stream" {
		t.Errorf("upload content type = %q, want application/octet-stream", upload.ContentType)
	}
	if upload.Body == nil || upload.Body.Type != "string" || upload.Body.Format != "binary" {
		t.Fatalf("upload body = %+v, want string/binary", upload.Body)
	}
}

func TestLoadTargetOpenAPI(t *testing.T) {
	endpoints, err := Load("../../target/openapi.yaml")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	// The target spec defines exactly five operations.
	if len(endpoints) != 5 {
		t.Fatalf("got %d endpoints, want 5: %v", len(endpoints), endpointKeys(endpoints))
	}

	wantKeys := []string{
		"GET /health",
		"GET /items/{id}",
		"GET /search",
		"POST /upload",
		"POST /users",
	}
	if keys := endpointKeys(endpoints); !reflect.DeepEqual(keys, wantKeys) {
		t.Fatalf("endpoint order = %v, want %v", keys, wantKeys)
	}

	createUser := findEndpoint(t, endpoints, "POST", "/users")
	if createUser.Body == nil {
		t.Fatal("POST /users body is nil")
	}
	if createUser.Body.Type != "object" {
		t.Errorf("POST /users body type = %q, want object", createUser.Body.Type)
	}
	if !reflect.DeepEqual(createUser.Body.Required, []string{"name", "age"}) {
		t.Errorf("POST /users body required = %v, want [name age]", createUser.Body.Required)
	}

	age := createUser.Body.Properties["age"]
	if age == nil || age.Type != "integer" || age.Format != "int64" {
		t.Fatalf("POST /users age = %+v, want integer/int64", age)
	}
	checkFloat(t, "age.minimum", age.Minimum, 0)
	checkFloat(t, "age.maximum", age.Maximum, 150)

	name := createUser.Body.Properties["name"]
	if name == nil {
		t.Fatal("POST /users body has no name property")
	}
	checkInt(t, "name.maxLength", name.MaxLength, 64)

	item := findEndpoint(t, endpoints, "GET", "/items/{id}")
	itemID := findParam(t, item, "id", model.InPath)
	if itemID.Schema == nil || itemID.Schema.Type != "integer" || itemID.Schema.Format != "int64" {
		t.Fatalf("GET /items/{id} id schema = %+v, want integer/int64", itemID.Schema)
	}
	checkFloat(t, "items id.minimum", itemID.Schema.Minimum, 0)
	checkFloat(t, "items id.maximum", itemID.Schema.Maximum, 99)

	upload := findEndpoint(t, endpoints, "POST", "/upload")
	if upload.ContentType != "*/*" {
		t.Errorf("upload content type = %q, want */*", upload.ContentType)
	}
	if upload.Body == nil || upload.Body.Type != "string" || upload.Body.Format != "binary" {
		t.Fatalf("upload body = %+v, want string/binary", upload.Body)
	}
}

func TestLoadInvalidFile(t *testing.T) {
	t.Run("malformed yaml", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "invalid.yaml")
		if err := os.WriteFile(path, []byte("openapi: 3.0.3\ninfo: [broken\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); err == nil {
			t.Fatal("Load(malformed file) = nil error, want error")
		}
	})

	t.Run("missing file", func(t *testing.T) {
		if _, err := Load(filepath.Join(t.TempDir(), "does-not-exist.yaml")); err == nil {
			t.Fatal("Load(missing file) = nil error, want error")
		}
	})
}

func endpointKeys(endpoints []model.Endpoint) []string {
	keys := make([]string, 0, len(endpoints))
	for _, ep := range endpoints {
		keys = append(keys, ep.Key())
	}
	return keys
}

func findEndpoint(t *testing.T, endpoints []model.Endpoint, method, path string) model.Endpoint {
	t.Helper()
	for _, ep := range endpoints {
		if ep.Method == method && ep.Path == path {
			return ep
		}
	}
	t.Fatalf("endpoint %s %s not found", method, path)
	return model.Endpoint{}
}

func findParam(t *testing.T, ep model.Endpoint, name string, in model.ParamLocation) model.Param {
	t.Helper()
	for _, p := range ep.Params {
		if p.Name == name && p.In == in {
			return p
		}
	}
	t.Fatalf("parameter %s (%s) not found in %s", name, in, ep.Key())
	return model.Param{}
}

func checkFloat(t *testing.T, label string, got *float64, want float64) {
	t.Helper()
	if got == nil {
		t.Fatalf("%s = nil, want %v", label, want)
	}
	if *got != want {
		t.Errorf("%s = %v, want %v", label, *got, want)
	}
}

func checkInt(t *testing.T, label string, got *int, want int) {
	t.Helper()
	if got == nil {
		t.Fatalf("%s = nil, want %d", label, want)
	}
	if *got != want {
		t.Errorf("%s = %d, want %d", label, *got, want)
	}
}
