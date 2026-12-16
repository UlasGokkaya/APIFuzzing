package tcpfuzz

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

const demoTemplateJSON = `{
  "name": "demo",
  "fields": [
    {"name": "magic", "kind": "bytes", "hex": "af5c", "role": "magic"},
    {"name": "version", "kind": "uint8", "value": 1},
    {"name": "type", "kind": "uint8", "value": 2},
    {"name": "length", "kind": "uint16be", "role": "length", "of": "payload"},
    {"name": "payload", "kind": "bytes", "text": "hello", "role": "payload"}
  ],
  "response": {
    "headerSize": 6,
    "lengthOffset": 4,
    "lengthKind": "uint16be"
  }
}`

func loadDemoTemplate(t *testing.T) *Template {
	t.Helper()
	tmpl, err := LoadTemplate("../../target/protocol.json")
	if err != nil {
		t.Fatalf("LoadTemplate(target/protocol.json): %v", err)
	}
	return tmpl
}

func writeTemplateFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "protocol.json")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write template: %v", err)
	}
	return path
}

func TestLoadTemplateAndEncode(t *testing.T) {
	tmpl := loadDemoTemplate(t)
	if tmpl.Name != "demo" {
		t.Fatalf("name = %q, want demo", tmpl.Name)
	}
	if len(tmpl.Fields) != 5 {
		t.Fatalf("fields = %d, want 5", len(tmpl.Fields))
	}
	if tmpl.Response.HeaderSize != 6 || tmpl.Response.LengthOffset != 4 || tmpl.Response.LengthKind != KindUint16BE {
		t.Fatalf("unexpected response spec: %+v", tmpl.Response)
	}
	typeField := tmpl.fieldByName("type")
	if typeField == nil || !reflect.DeepEqual(typeField.Values, []uint64{1, 2, 3}) {
		t.Fatalf("type.values = %v, want [1 2 3]", typeField.Values)
	}

	want, _ := hex.DecodeString("af5c0102000568656c6c6f")
	if got := tmpl.Encode(nil); !bytes.Equal(got, want) {
		t.Fatalf("Encode(nil) = % x, want % x", got, want)
	}

	// Payload override recomputes the length field automatically.
	want, _ = hex.DecodeString("af5c010200026869")
	if got := tmpl.Encode(map[string][]byte{"payload": []byte("hi")}); !bytes.Equal(got, want) {
		t.Fatalf("payload override = % x, want % x", got, want)
	}

	// Explicit length override is kept verbatim.
	want, _ = hex.DecodeString("af5c0102000068656c6c6f")
	if got := tmpl.Encode(map[string][]byte{"length": {0x00, 0x00}}); !bytes.Equal(got, want) {
		t.Fatalf("length override = % x, want % x", got, want)
	}

	// Overrides on other fields replace their bytes.
	want, _ = hex.DecodeString("dead0102000568656c6c6f")
	if got := tmpl.Encode(map[string][]byte{"magic": {0xde, 0xad}}); !bytes.Equal(got, want) {
		t.Fatalf("magic override = % x, want % x", got, want)
	}

	want, _ = hex.DecodeString("af5c0202000568656c6c6f")
	if got := tmpl.Encode(map[string][]byte{"version": {2}}); !bytes.Equal(got, want) {
		t.Fatalf("version override = % x, want % x", got, want)
	}

	// Both overrides together: length follows the payload override.
	want, _ = hex.DecodeString("dead0202000161")
	got := tmpl.Encode(map[string][]byte{"magic": {0xde, 0xad}, "version": {2}, "payload": []byte("a")})
	if !bytes.Equal(got, want) {
		t.Fatalf("combined overrides = % x, want % x", got, want)
	}
}

func TestLoadTemplateValidation(t *testing.T) {
	tests := []struct {
		name    string
		content string
	}{
		{name: "invalid json", content: "{"},
		{
			name: "missing name",
			content: `{"fields":[{"name":"a","kind":"uint8","value":1}],
				"response":{"headerSize":6,"lengthOffset":4,"lengthKind":"uint16be"}}`,
		},
		{
			name: "empty fields",
			content: `{"name":"x","fields":[],
				"response":{"headerSize":6,"lengthOffset":4,"lengthKind":"uint16be"}}`,
		},
		{
			name: "duplicate field",
			content: `{"name":"x","fields":[
				{"name":"a","kind":"uint8","value":1},
				{"name":"a","kind":"uint8","value":2}],
				"response":{"headerSize":6,"lengthOffset":4,"lengthKind":"uint16be"}}`,
		},
		{
			name: "unknown kind",
			content: `{"name":"x","fields":[{"name":"a","kind":"uint64","value":1}],
				"response":{"headerSize":6,"lengthOffset":4,"lengthKind":"uint16be"}}`,
		},
		{
			name: "missing numeric value",
			content: `{"name":"x","fields":[{"name":"a","kind":"uint8"}],
				"response":{"headerSize":6,"lengthOffset":4,"lengthKind":"uint16be"}}`,
		},
		{
			name: "numeric value out of range",
			content: `{"name":"x","fields":[{"name":"a","kind":"uint8","value":256}],
				"response":{"headerSize":6,"lengthOffset":4,"lengthKind":"uint16be"}}`,
		},
		{
			name: "values on bytes field",
			content: `{"name":"x","fields":[{"name":"a","kind":"bytes","text":"x","values":[1]}],
				"response":{"headerSize":6,"lengthOffset":4,"lengthKind":"uint16be"}}`,
		},
		{
			name: "values on non-uint8 field",
			content: `{"name":"x","fields":[{"name":"a","kind":"uint16be","value":1,"values":[1]}],
				"response":{"headerSize":6,"lengthOffset":4,"lengthKind":"uint16be"}}`,
		},
		{
			name: "values entry out of range",
			content: `{"name":"x","fields":[{"name":"a","kind":"uint8","value":1,"values":[256]}],
				"response":{"headerSize":6,"lengthOffset":4,"lengthKind":"uint16be"}}`,
		},
		{
			name: "bytes missing hex and text",
			content: `{"name":"x","fields":[{"name":"a","kind":"bytes"}],
				"response":{"headerSize":6,"lengthOffset":4,"lengthKind":"uint16be"}}`,
		},
		{
			name: "bytes both hex and text",
			content: `{"name":"x","fields":[{"name":"a","kind":"bytes","hex":"00","text":"x"}],
				"response":{"headerSize":6,"lengthOffset":4,"lengthKind":"uint16be"}}`,
		},
		{
			name: "invalid hex",
			content: `{"name":"x","fields":[{"name":"a","kind":"bytes","hex":"zz"}],
				"response":{"headerSize":6,"lengthOffset":4,"lengthKind":"uint16be"}}`,
		},
		{
			name: "odd hex",
			content: `{"name":"x","fields":[{"name":"a","kind":"bytes","hex":"abc"}],
				"response":{"headerSize":6,"lengthOffset":4,"lengthKind":"uint16be"}}`,
		},
		{
			name: "unknown role",
			content: `{"name":"x","fields":[{"name":"a","kind":"bytes","text":"x","role":"checksum"}],
				"response":{"headerSize":6,"lengthOffset":4,"lengthKind":"uint16be"}}`,
		},
		{
			name: "length missing of",
			content: `{"name":"x","fields":[
				{"name":"len","kind":"uint16be","role":"length"},
				{"name":"p","kind":"bytes","text":"x"}],
				"response":{"headerSize":6,"lengthOffset":4,"lengthKind":"uint16be"}}`,
		},
		{
			name: "length refers to unknown field",
			content: `{"name":"x","fields":[
				{"name":"len","kind":"uint16be","role":"length","of":"missing"},
				{"name":"p","kind":"bytes","text":"x"}],
				"response":{"headerSize":6,"lengthOffset":4,"lengthKind":"uint16be"}}`,
		},
		{
			name: "length on bytes field",
			content: `{"name":"x","fields":[
				{"name":"len","kind":"bytes","text":"x","role":"length","of":"p"},
				{"name":"p","kind":"bytes","text":"x"}],
				"response":{"headerSize":6,"lengthOffset":4,"lengthKind":"uint16be"}}`,
		},
		{
			name: "two length fields",
			content: `{"name":"x","fields":[
				{"name":"len1","kind":"uint16be","role":"length","of":"p"},
				{"name":"len2","kind":"uint16be","role":"length","of":"p"},
				{"name":"p","kind":"bytes","text":"x"}],
				"response":{"headerSize":6,"lengthOffset":4,"lengthKind":"uint16be"}}`,
		},
		{
			name: "missing response header size",
			content: `{"name":"x","fields":[{"name":"a","kind":"uint8","value":1}],
				"response":{"lengthOffset":0,"lengthKind":"uint8"}}`,
		},
		{
			name: "bad response length kind",
			content: `{"name":"x","fields":[{"name":"a","kind":"uint8","value":1}],
				"response":{"headerSize":6,"lengthOffset":4,"lengthKind":"uint16le"}}`,
		},
		{
			name: "response length outside header",
			content: `{"name":"x","fields":[{"name":"a","kind":"uint8","value":1}],
				"response":{"headerSize":5,"lengthOffset":4,"lengthKind":"uint16be"}}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := writeTemplateFile(t, tt.content)
			if tmpl, err := LoadTemplate(path); err == nil {
				t.Fatalf("LoadTemplate() = %+v, want error", tmpl)
			}
		})
	}

	// The canonical fixture parses cleanly.
	if tmpl, err := LoadTemplate(writeTemplateFile(t, demoTemplateJSON)); err != nil {
		t.Fatalf("LoadTemplate(valid): %v", err)
	} else if tmpl.Name != "demo" {
		t.Fatalf("name = %q, want demo", tmpl.Name)
	}
}
