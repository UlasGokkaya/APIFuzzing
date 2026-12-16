package tcpfuzz

import (
	"bytes"
	"fmt"
	"hash/fnv"
	"math/rand/v2"

	"apifuzz/internal/model"
)

func fnv64(s string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(s))
	return h.Sum64()
}

// newRand builds the deterministic rand source for one category.
func newRand(seed uint64, cat model.Category) *rand.Rand {
	return rand.New(rand.NewPCG(seed, fnv64(string(cat))))
}

// builder materializes FuzzCases for one protocol template and category.
type builder struct {
	t        *Template
	endpoint string
	cat      model.Category
	r        *rand.Rand
	n        int
}

func newBuilder(t *Template, cat model.Category, seed uint64) *builder {
	return &builder{
		t:        t,
		endpoint: "TCP " + t.Name,
		cat:      cat,
		r:        newRand(seed, cat),
	}
}

func (b *builder) add(desc string, body []byte) model.FuzzCase {
	c := model.FuzzCase{
		ID:          fmt.Sprintf("%s#%s#%d", b.endpoint, b.cat, b.n),
		Endpoint:    b.endpoint,
		Category:    b.cat,
		Description: desc,
		Method:      "TCP",
		Path:        "",
		Body:        body,
	}
	b.n++
	return c
}

// Mutate generates all mutation families for t. The output is deterministic
// for a given template and seed.
func Mutate(t *Template, seed uint64) []model.FuzzCase {
	if t == nil {
		return nil
	}
	out := make([]model.FuzzCase, 0, 128)
	out = append(out, mutateValid(t, seed)...)
	out = append(out, mutateBoundary(t, seed)...)
	out = append(out, mutateMalformed(t, seed)...)
	out = append(out, mutateOverflow(t, seed)...)
	return out
}

func mutateValid(t *Template, seed uint64) []model.FuzzCase {
	b := newBuilder(t, model.CatValid, seed)
	return []model.FuzzCase{b.add("valid template frame", t.Encode(nil))}
}

func mutateBoundary(t *Template, seed uint64) []model.FuzzCase {
	b := newBuilder(t, model.CatBoundary, seed)
	var out []model.FuzzCase

	if lf := t.fieldByRole(roleLength); lf != nil {
		actual := 0
		if target := t.fieldByName(lf.Of); target != nil {
			actual = len(templateFieldBytes(target))
		}
		actualU := uint64(actual)
		minusOne := uint64(0)
		if actual > 0 {
			minusOne = actualU - 1
		}
		max := maxForKind(lf.Kind)
		values := []struct {
			label string
			value uint64
		}{
			{"0", 0},
			{"1", 1},
			{fmt.Sprintf("actual-1 (%d)", minusOne), minusOne},
			{fmt.Sprintf("actual+1 (%d)", actualU+1), actualU + 1},
			{fmt.Sprintf("max (%d)", max), max},
		}
		for _, v := range values {
			frame := t.Encode(map[string][]byte{lf.Name: encodeNum(lf.Kind, v.value)})
			out = append(out, b.add(fmt.Sprintf("length = %s", v.label), frame))
		}
	}

	if pf := t.payloadField(); pf != nil {
		for _, size := range []int{511, 512, 513, 4096} {
			frame := t.Encode(map[string][]byte{pf.Name: bytes.Repeat([]byte{'A'}, size)})
			out = append(out, b.add(fmt.Sprintf("payload size %d with correct length", size), frame))
		}
	}

	payloadField := t.payloadField()
	for i := range t.Fields {
		f := &t.Fields[i]
		if f.Role == roleLength {
			continue
		}
		if _, numeric := kindWidth(f.Kind); !numeric {
			continue
		}
		for _, v := range numericBoundaryValues(f) {
			frame := t.Encode(map[string][]byte{f.Name: encodeNum(f.Kind, v.value)})
			out = append(out, b.add(fmt.Sprintf("%s = %s", f.Name, v.label), frame))
			if payloadField == nil || payloadField.Name == f.Name {
				continue
			}
			for _, combo := range []struct {
				label   string
				payload []byte
			}{
				{"empty payload", []byte{}},
				{"1-byte payload", []byte{'A'}},
			} {
				frame := t.Encode(map[string][]byte{
					f.Name:            encodeNum(f.Kind, v.value),
					payloadField.Name: combo.payload,
				})
				out = append(out, b.add(fmt.Sprintf("%s = %s with %s", f.Name, v.label, combo.label), frame))
			}
		}
	}

	return out
}

// numericBoundaryValues returns the deterministic numeric values tried for a
// non-length numeric field: generic boundary values plus, for uint8 fields,
// every enum-like value from the template's optional "values" list.
func numericBoundaryValues(f *Field) []struct {
	label string
	value uint64
} {
	max := maxForKind(f.Kind)
	values := []struct {
		label string
		value uint64
	}{
		{"0", 0},
		{"1", 1},
		{fmt.Sprintf("max (%d)", max), max},
		{fmt.Sprintf("max-1 (%d)", max-1), max - 1},
	}
	seen := make(map[uint64]bool, len(values)+len(f.Values))
	for _, v := range values {
		seen[v.value] = true
	}
	if f.Kind == KindUint8 {
		for _, v := range f.Values {
			if seen[v] {
				continue
			}
			seen[v] = true
			values = append(values, struct {
				label string
				value uint64
			}{fmt.Sprintf("%d", v), v})
		}
	}
	return values
}

func mutateMalformed(t *Template, seed uint64) []model.FuzzCase {
	b := newBuilder(t, model.CatMalformed, seed)
	var out []model.FuzzCase
	valid := t.Encode(nil)

	if mf := t.fieldByRole(roleMagic); mf != nil {
		raw := templateFieldBytes(mf)
		for i := range raw {
			flipped := append([]byte(nil), raw...)
			flipped[i] ^= 0xFF
			frame := t.Encode(map[string][]byte{mf.Name: flipped})
			out = append(out, b.add(fmt.Sprintf("magic byte %d flipped", i), frame))
		}
	}

	payloadStart := len(valid)
	if pf := t.payloadField(); pf != nil {
		start := 0
		for i := range t.Fields {
			if t.Fields[i].Name == pf.Name {
				payloadStart = start
				break
			}
			start += len(templateFieldBytes(&t.Fields[i]))
		}
	}
	headerLen := t.Response.HeaderSize
	if headerLen > len(valid) {
		headerLen = len(valid)
	}
	if headerLen < 0 {
		headerLen = 0
	}

	if headerLen > 0 {
		frame := append([]byte(nil), valid[:headerLen]...)
		out = append(out, b.add(fmt.Sprintf("truncated frame: header only (%d bytes)", len(frame)), frame))
	}
	if half := headerLen / 2; half > 0 {
		frame := append([]byte(nil), valid[:half]...)
		out = append(out, b.add(fmt.Sprintf("truncated frame: half header (%d bytes)", len(frame)), frame))
	}
	if len(valid) > 0 {
		frame := append([]byte(nil), valid[:1]...)
		out = append(out, b.add("truncated frame: 1 byte", frame))
	}
	if payloadStart < len(valid) {
		payloadLen := len(valid) - payloadStart
		cut := payloadLen / 2
		frame := append([]byte(nil), valid[:payloadStart+cut]...)
		out = append(out, b.add(fmt.Sprintf("truncated frame: payload cut in half (%d bytes)", len(frame)), frame))
	}

	if len(valid) > 0 {
		for i := 0; i < 16; i++ {
			frame := append([]byte(nil), valid...)
			pos := b.r.IntN(len(frame))
			bit := b.r.IntN(8)
			frame[pos] ^= byte(1 << bit)
			out = append(out, b.add(fmt.Sprintf("single-bit flip #%d at byte %d bit %d", i, pos, bit), frame))
		}
	}

	if len(valid) >= 2 {
		for i := 0; i < 8; i++ {
			frame := append([]byte(nil), valid...)
			start := b.r.IntN(len(frame))
			n := 2 + b.r.IntN(7)
			for j := 0; j < n; j++ {
				idx := (start + j) % len(frame)
				frame[idx] ^= byte(1 + b.r.IntN(255))
			}
			out = append(out, b.add(fmt.Sprintf("multi-byte corruption #%d at offset %d (%d bytes)", i, start, n), frame))
		}
	}

	two := make([]byte, 0, 2*len(valid))
	two = append(two, valid...)
	two = append(two, valid...)
	out = append(out, b.add("two valid frames concatenated", two))

	if lf := t.fieldByRole(roleLength); lf != nil {
		actual := uint64(0)
		if target := t.fieldByName(lf.Of); target != nil {
			actual = uint64(len(templateFieldBytes(target)))
		}
		claimed := actual + 100
		if max := maxForKind(lf.Kind); claimed > max {
			claimed = max
		}
		frame := t.Encode(map[string][]byte{lf.Name: encodeNum(lf.Kind, claimed)})
		out = append(out, b.add("length claims 100 more bytes than sent", frame))
	}

	return out
}

func mutateOverflow(t *Template, seed uint64) []model.FuzzCase {
	b := newBuilder(t, model.CatOverflow, seed)
	var out []model.FuzzCase

	if pf := t.payloadField(); pf != nil {
		frame := t.Encode(map[string][]byte{pf.Name: bytes.Repeat([]byte{'A'}, 65535)})
		out = append(out, b.add("payload 65535 bytes with correct length", frame))

		frame = t.Encode(map[string][]byte{pf.Name: bytes.Repeat([]byte{0xFF}, 65536)})
		out = append(out, b.add("payload 64 KiB (65536 bytes) of 0xFF", frame))
	}

	garbage := make([]byte, 8<<10)
	for i := range garbage {
		garbage[i] = byte(b.r.IntN(256))
	}
	out = append(out, b.add("8 KiB random garbage (1000 frames-worth)", garbage))

	return out
}
