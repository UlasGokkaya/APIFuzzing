package tcpfuzz

import (
	"encoding/binary"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"apifuzz/internal/model"
)

func TestMutateDeterministicAndUniqueIDs(t *testing.T) {
	tmpl := loadDemoTemplate(t)
	a := Mutate(tmpl, 42)
	b := Mutate(tmpl, 42)
	if len(a) == 0 {
		t.Fatal("no cases generated")
	}
	if !reflect.DeepEqual(a, b) {
		t.Fatalf("same seed produced different output (%d vs %d cases)", len(a), len(b))
	}

	seen := make(map[string]struct{}, len(a))
	perCat := make(map[model.Category]int)
	for _, c := range a {
		if _, dup := seen[c.ID]; dup {
			t.Fatalf("duplicate case ID %q", c.ID)
		}
		seen[c.ID] = struct{}{}
		perCat[c.Category]++
		if c.Endpoint != "TCP demo" {
			t.Errorf("case %q: endpoint = %q, want %q", c.ID, c.Endpoint, "TCP demo")
		}
		if c.Method != "TCP" {
			t.Errorf("case %q: method = %q, want TCP", c.ID, c.Method)
		}
		if c.Path != "" {
			t.Errorf("case %q: path = %q, want empty", c.ID, c.Path)
		}
		if c.Description == "" {
			t.Errorf("case %q: empty description", c.ID)
		}
		wantPrefix := "TCP demo#" + string(c.Category) + "#"
		if !strings.HasPrefix(c.ID, wantPrefix) {
			t.Errorf("case %q: ID does not start with %q", c.ID, wantPrefix)
		}
		if len(c.Body) == 0 {
			t.Errorf("case %q: empty body", c.ID)
		}
	}
	for _, cat := range []model.Category{model.CatValid, model.CatBoundary, model.CatMalformed, model.CatOverflow} {
		if perCat[cat] == 0 {
			t.Errorf("category %s generated no cases", cat)
		}
	}

	// A different seed must perturb at least the random malformed/overflow cases.
	if reflect.DeepEqual(a, Mutate(tmpl, 43)) {
		t.Error("different seeds produced identical output")
	}
}

func TestMutateValidBoundaryAndSpecificCases(t *testing.T) {
	tmpl := loadDemoTemplate(t)
	cases := Mutate(tmpl, 7)

	find := func(cat model.Category, substr string) (model.FuzzCase, bool) {
		for _, c := range cases {
			if c.Category == cat && strings.Contains(c.Description, substr) {
				return c, true
			}
		}
		return model.FuzzCase{}, false
	}

	valid, ok := find(model.CatValid, "valid")
	if !ok {
		t.Fatal("missing valid case")
	}
	if !reflect.DeepEqual(valid.Body, tmpl.Encode(nil)) {
		t.Fatalf("valid body = % x, want template frame % x", valid.Body, tmpl.Encode(nil))
	}

	// Payload sizes with automatically computed length fields.
	for _, size := range []int{511, 512, 513, 4096} {
		c, ok := find(model.CatBoundary, "payload size")
		if !ok {
			t.Fatal("missing payload size case")
		}
		found := false
		for _, candidate := range cases {
			if candidate.Category == model.CatBoundary &&
				strings.Contains(candidate.Description, "payload size") &&
				len(candidate.Body) == 6+size {
				gotLen := int(binary.BigEndian.Uint16(candidate.Body[4:6]))
				if gotLen != size {
					t.Errorf("case %q: length field = %d, want %d", candidate.ID, gotLen, size)
				}
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing payload size %d case (first was %q)", size, c.Description)
		}
	}

	// Length boundary values 0, 1, 4, 6, 65535.
	for _, wantLen := range []int{0, 1, 4, 6, 65535} {
		found := false
		for _, c := range cases {
			if c.Category != model.CatBoundary || !strings.HasPrefix(c.Description, "length = ") {
				continue
			}
			if len(c.Body) >= 6 && int(binary.BigEndian.Uint16(c.Body[4:6])) == wantLen {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("missing boundary case with length %d", wantLen)
		}
	}

	// Malformed truncated frames include cases shorter than the 6-byte header.
	foundShort := false
	for _, c := range cases {
		if c.Category == model.CatMalformed && len(c.Body) < tmpl.Response.HeaderSize {
			foundShort = true
			break
		}
	}
	if !foundShort {
		t.Error("no malformed truncated case shorter than header")
	}
	for _, c := range cases {
		if c.Category == model.CatMalformed && c.Description == "truncated frame: 1 byte" && len(c.Body) != 1 {
			t.Errorf("1-byte truncated case has %d bytes", len(c.Body))
		}
	}

	// Length claims 100 more bytes than sent (5-byte payload -> 105).
	claim, ok := find(model.CatMalformed, "claims 100 more")
	if !ok {
		t.Fatal("missing length claim case")
	}
	if got := int(binary.BigEndian.Uint16(claim.Body[4:6])); got != 105 {
		t.Fatalf("claimed length = %d, want 105", got)
	}
	if len(claim.Body) != 11 {
		t.Fatalf("claimed-length frame has %d bytes, want 11", len(claim.Body))
	}

	// Magic byte flips.
	if _, ok := find(model.CatMalformed, "magic byte 0 flipped"); !ok {
		t.Error("missing magic byte 0 flip")
	}
	if _, ok := find(model.CatMalformed, "magic byte 1 flipped"); !ok {
		t.Error("missing magic byte 1 flip")
	}

	// Two concatenated frames.
	two, ok := find(model.CatMalformed, "two valid frames")
	if !ok {
		t.Fatal("missing concatenated frames case")
	}
	if len(two.Body) != 2*len(tmpl.Encode(nil)) {
		t.Fatalf("concatenated frame length = %d, want %d", len(two.Body), 2*len(tmpl.Encode(nil)))
	}

	// Overflow payloads and garbage.
	big, ok := find(model.CatOverflow, "65535")
	if !ok {
		t.Fatal("missing 65535-byte payload case")
	}
	if len(big.Body) != 6+65535 {
		t.Fatalf("65535-byte frame length = %d, want %d", len(big.Body), 6+65535)
	}
	if got := int(binary.BigEndian.Uint16(big.Body[4:6])); got != 65535 {
		t.Fatalf("65535-byte length field = %d, want 65535", got)
	}
	ff, ok := find(model.CatOverflow, "64 KiB")
	if !ok {
		t.Fatal("missing 64 KiB payload case")
	}
	if len(ff.Body) != 6+65536 {
		t.Fatalf("64 KiB frame length = %d, want %d", len(ff.Body), 6+65536)
	}
	garbage, ok := find(model.CatOverflow, "random garbage")
	if !ok {
		t.Fatal("missing garbage case")
	}
	if len(garbage.Body) != 8<<10 {
		t.Fatalf("garbage length = %d, want %d", len(garbage.Body), 8<<10)
	}
}

func TestMutateCombinationPayloadsAndEnumValues(t *testing.T) {
	tmpl := loadDemoTemplate(t)
	cases := Mutate(tmpl, 42)

	find := func(substr string) (model.FuzzCase, bool) {
		for _, c := range cases {
			if c.Category == model.CatBoundary && c.Description == substr {
				return c, true
			}
		}
		return model.FuzzCase{}, false
	}

	// The template's optional "values" list adds enum-like uint8 mutations.
	for _, v := range []byte{1, 2, 3} {
		desc := fmt.Sprintf("type = %d", v)
		c, ok := find(desc)
		if !ok {
			t.Fatalf("missing boundary case %q", desc)
		}
		if len(c.Body) != 6+5 || c.Body[3] != v {
			t.Errorf("%s: body = % x, want type byte %d and 5-byte payload", desc, c.Body, v)
		}
	}

	// Every numeric non-length field value is also tried with empty and
	// 1-byte payloads, with the length field recomputed.
	empty, ok := find("type = 3 with empty payload")
	if !ok {
		t.Fatal("missing 'type = 3 with empty payload' boundary case")
	}
	wantEmpty := []byte{0xAF, 0x5C, 0x01, 0x03, 0x00, 0x00}
	if !reflect.DeepEqual(empty.Body, wantEmpty) {
		t.Fatalf("empty-payload body = % x, want % x", empty.Body, wantEmpty)
	}
	one, ok := find("type = 3 with 1-byte payload")
	if !ok {
		t.Fatal("missing 'type = 3 with 1-byte payload' boundary case")
	}
	wantOne := []byte{0xAF, 0x5C, 0x01, 0x03, 0x00, 0x01, 'A'}
	if !reflect.DeepEqual(one.Body, wantOne) {
		t.Fatalf("1-byte-payload body = % x, want % x", one.Body, wantOne)
	}

	// Every combination case is present for version as well.
	for _, desc := range []string{
		"version = 0 with empty payload",
		"version = 1 with 1-byte payload",
		"version = max-1 (254) with empty payload",
		"version = max (255) with 1-byte payload",
		"type = max (255) with empty payload",
		"type = max-1 (254) with 1-byte payload",
	} {
		if _, ok := find(desc); !ok {
			t.Errorf("missing combination case %q", desc)
		}
	}

	// No duplicate descriptions/values were emitted for overlapping enum
	// entries (type = 1 is in the values list and in the generic set).
	count := 0
	for _, c := range cases {
		if c.Category == model.CatBoundary && strings.HasPrefix(c.Description, "type = ") {
			count++
		}
	}
	// 6 distinct values (0, 1, 254, 255, 2, 3) * 3 payload variants.
	if count != 6*3 {
		t.Errorf("type boundary/combination cases = %d, want %d", count, 6*3)
	}
}
