// Package tcpfuzz generates and sends binary protocol fuzz cases described by
// a JSON template. It mirrors the HTTP generator/runner split: mutations are
// fully materialized model.FuzzCase values and the runner only sends them.
package tcpfuzz

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
)

// Field kinds supported by templates.
const (
	KindUint8    = "uint8"
	KindUint16BE = "uint16be"
	KindUint32BE = "uint32be"
	KindBytes    = "bytes"

	roleMagic   = "magic"
	roleLength  = "length"
	rolePayload = "payload"
)

// Field is one field in a protocol frame template, in wire order.
type Field struct {
	Name   string   `json:"name"`
	Kind   string   `json:"kind"`
	Hex    string   `json:"hex,omitempty"`
	Text   string   `json:"text,omitempty"`
	Value  *uint64  `json:"value,omitempty"`
	Values []uint64 `json:"values,omitempty"`
	Role   string   `json:"role,omitempty"`
	Of     string   `json:"of,omitempty"`
}

// ResponseSpec describes how to read one response frame from the target.
type ResponseSpec struct {
	HeaderSize   int    `json:"headerSize"`
	LengthOffset int    `json:"lengthOffset"`
	LengthKind   string `json:"lengthKind"`
}

// Template describes one binary frame layout and its response framing.
type Template struct {
	Name     string       `json:"name"`
	Fields   []Field      `json:"fields"`
	Response ResponseSpec `json:"response"`
}

// LoadTemplate reads, parses and validates a protocol template JSON file.
func LoadTemplate(path string) (*Template, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read template %s: %w", path, err)
	}
	var t Template
	if err := json.Unmarshal(data, &t); err != nil {
		return nil, fmt.Errorf("parse template %s: %w", path, err)
	}
	if err := t.Validate(); err != nil {
		return nil, fmt.Errorf("invalid template %s: %w", path, err)
	}
	return &t, nil
}

// Validate checks that the template is internally consistent.
func (t *Template) Validate() error {
	if t.Name == "" {
		return fmt.Errorf("name is required")
	}
	if len(t.Fields) == 0 {
		return fmt.Errorf("fields must not be empty")
	}

	byName := make(map[string]*Field, len(t.Fields))
	for i := range t.Fields {
		f := &t.Fields[i]
		if f.Name == "" {
			return fmt.Errorf("field %d: name is required", i)
		}
		if _, dup := byName[f.Name]; dup {
			return fmt.Errorf("duplicate field name %q", f.Name)
		}
		byName[f.Name] = f

		width, numeric := kindWidth(f.Kind)
		if !numeric && f.Kind != KindBytes {
			return fmt.Errorf("field %q: unknown kind %q", f.Name, f.Kind)
		}
		switch f.Role {
		case "", roleMagic, roleLength, rolePayload:
		default:
			return fmt.Errorf("field %q: unknown role %q", f.Name, f.Role)
		}

		if numeric {
			if f.Value == nil && f.Role != roleLength {
				return fmt.Errorf("field %q: numeric kind %q requires value", f.Name, f.Kind)
			}
			max := uint64(1)<<(8*width) - 1
			if f.Value != nil && *f.Value > max {
				return fmt.Errorf("field %q: value %d exceeds %s max %d", f.Name, *f.Value, f.Kind, max)
			}
			if len(f.Values) > 0 {
				if f.Kind != KindUint8 {
					return fmt.Errorf("field %q: values is only supported for uint8 fields", f.Name)
				}
				for _, v := range f.Values {
					if v > max {
						return fmt.Errorf("field %q: values entry %d exceeds %s max %d", f.Name, v, f.Kind, max)
					}
				}
			}
			if f.Hex != "" || f.Text != "" {
				return fmt.Errorf("field %q: numeric kind %q cannot set hex or text", f.Name, f.Kind)
			}
		} else {
			if len(f.Values) > 0 {
				return fmt.Errorf("field %q: values is only supported for uint8 fields", f.Name)
			}
			if f.Value != nil {
				return fmt.Errorf("field %q: bytes kind cannot set value", f.Name)
			}
			if f.Hex != "" && f.Text != "" {
				return fmt.Errorf("field %q: set either hex or text, not both", f.Name)
			}
			if f.Hex == "" && f.Text == "" {
				return fmt.Errorf("field %q: bytes kind requires hex or text", f.Name)
			}
			if f.Hex != "" {
				if len(f.Hex)%2 != 0 {
					return fmt.Errorf("field %q: hex value must have even length", f.Name)
				}
				if _, err := hex.DecodeString(f.Hex); err != nil {
					return fmt.Errorf("field %q: invalid hex: %w", f.Name, err)
				}
			}
		}
	}

	lengthFields := 0
	for i := range t.Fields {
		f := &t.Fields[i]
		if f.Role != roleLength {
			continue
		}
		lengthFields++
		if _, numeric := kindWidth(f.Kind); !numeric {
			return fmt.Errorf("field %q: length field must be numeric", f.Name)
		}
		if f.Of == "" {
			return fmt.Errorf("field %q: length field requires of", f.Name)
		}
		if f.Of == f.Name {
			return fmt.Errorf("field %q: length field cannot refer to itself", f.Name)
		}
		if _, ok := byName[f.Of]; !ok {
			return fmt.Errorf("field %q: length field refers to unknown field %q", f.Name, f.Of)
		}
	}
	if lengthFields > 1 {
		return fmt.Errorf("at most one length field is allowed")
	}

	if err := validateResponse(t.Response); err != nil {
		return err
	}
	return nil
}

func validateResponse(r ResponseSpec) error {
	if r.HeaderSize <= 0 {
		return fmt.Errorf("response.headerSize must be positive")
	}
	width, numeric := kindWidth(r.LengthKind)
	if !numeric {
		return fmt.Errorf("response.lengthKind %q must be uint8, uint16be or uint32be", r.LengthKind)
	}
	if r.LengthOffset < 0 {
		return fmt.Errorf("response.lengthOffset must not be negative")
	}
	if r.LengthOffset+width > r.HeaderSize {
		return fmt.Errorf("response length field at offset %d width %d exceeds headerSize %d", r.LengthOffset, width, r.HeaderSize)
	}
	return nil
}

func kindWidth(kind string) (int, bool) {
	switch kind {
	case KindUint8:
		return 1, true
	case KindUint16BE:
		return 2, true
	case KindUint32BE:
		return 4, true
	default:
		return 0, false
	}
}

func maxForKind(kind string) uint64 {
	width, ok := kindWidth(kind)
	if !ok {
		return 0
	}
	return uint64(1)<<(8*width) - 1
}

// encodeNum encodes v in the big-endian representation for kind. Values larger
// than the field width are truncated to their low bits.
func encodeNum(kind string, v uint64) []byte {
	width, _ := kindWidth(kind)
	switch width {
	case 1:
		return []byte{byte(v)}
	case 2:
		out := make([]byte, 2)
		binary.BigEndian.PutUint16(out, uint16(v))
		return out
	case 4:
		out := make([]byte, 4)
		binary.BigEndian.PutUint32(out, uint32(v))
		return out
	default:
		return nil
	}
}

func (t *Template) fieldByName(name string) *Field {
	for i := range t.Fields {
		if t.Fields[i].Name == name {
			return &t.Fields[i]
		}
	}
	return nil
}

func (t *Template) fieldByRole(role string) *Field {
	for i := range t.Fields {
		if t.Fields[i].Role == role {
			return &t.Fields[i]
		}
	}
	return nil
}

func (t *Template) payloadField() *Field {
	if f := t.fieldByRole(rolePayload); f != nil {
		return f
	}
	if lf := t.fieldByRole(roleLength); lf != nil && lf.Of != "" {
		return t.fieldByName(lf.Of)
	}
	return nil
}

// templateFieldBytes returns the field's bytes from the template itself,
// without any length recomputation or overrides.
func templateFieldBytes(f *Field) []byte {
	if f == nil {
		return nil
	}
	if _, numeric := kindWidth(f.Kind); numeric {
		var v uint64
		if f.Value != nil {
			v = *f.Value
		}
		return encodeNum(f.Kind, v)
	}
	if f.Hex != "" {
		b, _ := hex.DecodeString(f.Hex)
		return b
	}
	return []byte(f.Text)
}

// Encode serializes the template into raw frame bytes. Values in overrides
// replace the corresponding field's encoded bytes verbatim; a length field is
// computed automatically from its "of" field unless it is present in overrides.
func (t *Template) Encode(overrides map[string][]byte) []byte {
	values := make(map[string][]byte, len(t.Fields))
	for i := range t.Fields {
		f := &t.Fields[i]
		if ov, ok := overrides[f.Name]; ok {
			values[f.Name] = ov
			continue
		}
		values[f.Name] = templateFieldBytes(f)
	}

	for i := range t.Fields {
		f := &t.Fields[i]
		if f.Role != roleLength {
			continue
		}
		if _, overridden := overrides[f.Name]; overridden {
			continue
		}
		target := values[f.Of]
		values[f.Name] = encodeNum(f.Kind, uint64(len(target)))
	}

	total := 0
	for i := range t.Fields {
		total += len(values[t.Fields[i].Name])
	}
	out := make([]byte, 0, total)
	for i := range t.Fields {
		out = append(out, values[t.Fields[i].Name]...)
	}
	return out
}
