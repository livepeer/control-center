package schema

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"reflect"
	"unicode/utf8"
	"uuid"
)

// CanonicalBytes uses fixed declaration order and Go's default HTML/Unicode
// escaping. Transport need not preserve these bytes; storage must preserve them.
func CanonicalBytes(d DefinitionV1) ([]byte, error) {
	if err := Validate(d); err != nil {
		return nil, err
	}
	b, err := json.Marshal(d)
	if len(b) > MaxCanonicalBytes {
		return nil, &ValidationError{Fields: []FieldError{{Path: "$", Code: "invalid_field", Message: "Canonical definition exceeds 512 KiB."}}}
	}
	return b, err
}
func Digest(b []byte) string { sum := sha256.Sum256(b); return "sha256:" + hex.EncodeToString(sum[:]) }

// DecodeCanonical validates complete normalized data, not current publication
// policy. Recompute the digest after canonical encoding, not over wire bytes.
func DecodeCanonical(b []byte) (DefinitionV1, error) {
	var d DefinitionV1
	e := new(ValidationError)
	if len(b) > MaxCanonicalBytes || !utf8.Valid(b) {
		e.add("$", "Invalid or oversized normalized JSON.")
		return d, e
	}
	decoder := jsontext.NewDecoder(bytes.NewBuffer(b), jsontext.AllowDuplicateNames(false))
	if err := inspectCanonical(decoder, &definitionShape, "", e); err != nil && err != e {
		return d, invalidCanonicalJSON()
	}
	if err := e.err(); err != nil {
		return d, err
	}
	if err := jsonv2.Unmarshal(b, &d, jsonv2.RejectUnknownMembers(true), jsontext.AllowDuplicateNames(false)); err != nil {
		return d, invalidCanonicalJSON()
	}
	return d, Validate(d)
}

func invalidCanonicalJSON() error {
	e := new(ValidationError)
	e.add("$", "Invalid normalized JSON: duplicate, unknown, or wrongly typed field.")
	return e
}

var errCanonicalShape = errors.New("unexpected normalized JSON field or value")

// Check collection sizes and field presence before allocating the typed
// definition. The typed decoder still checks scalar types and ranges.
func inspectCanonical(decoder *jsontext.Decoder, shape *valueShape, path string, e *ValidationError) error {
	kind := decoder.PeekKind()
	if kind == 'n' {
		if !shape.nullable {
			e.add(path, "Normalized field cannot be null.")
		}
		return decoder.SkipValue()
	}
	switch shape.kind {
	case reflect.Struct, reflect.Map:
		if kind != '{' {
			return errCanonicalShape
		}
	case reflect.Slice:
		if kind != '[' {
			return errCanonicalShape
		}
	default:
		if kind == '{' || kind == '[' {
			return errCanonicalShape
		}
		return decoder.SkipValue()
	}

	if _, err := decoder.ReadToken(); err != nil {
		return err
	}
	seen := make([]bool, len(shape.fields))
	for n := 0; ; n++ {
		if next := decoder.PeekKind(); next == '}' || next == ']' || next == 0 {
			break
		}
		value := shape.element
		var name string
		if kind == '{' {
			token, err := decoder.ReadToken()
			if err != nil {
				return err
			}
			name = token.String()
			if shape.kind == reflect.Struct {
				i, ok := shape.byName[name]
				if !ok {
					return errCanonicalShape
				}
				seen[i] = true
				value = &shape.fields[i]
			}
		}
		if shape.exceedsSize(n + 1) {
			e.add(path, fmt.Sprintf("length exceeds max %d", shape.maxItems))
			return e
		}
		var childPath string
		if kind == '[' {
			childPath = fmt.Sprintf("%s[%d]", path, n)
		} else {
			childPath = member(path, name)
		}
		if err := inspectCanonical(decoder, value, childPath, e); err != nil {
			return err
		}
	}
	if _, err := decoder.ReadToken(); err != nil {
		return err
	}
	for i, field := range shape.fields {
		if !seen[i] && !field.omitEmpty {
			e.add(member(path, field.name), "Normalized field is missing.")
		}
	}
	return nil
}

type RevisionRef struct {
	RevisionID string `json:"revision_id"`
	Digest     string `json:"digest"`
}
type ResolvedRevision struct {
	RevisionRef
	Name            string       `json:"name"`
	AppVersion      string       `json:"app_version"`
	Revision        int64        `json:"revision"`
	SchemaVersion   int          `json:"schema_version"`
	CanonicalFormat string       `json:"canonical_format"`
	Definition      DefinitionV1 `json:"definition"`
}

func (r ResolvedRevision) Verify() error {
	id, err := uuid.Parse(r.RevisionID)
	if err != nil || id.String() != r.RevisionID || id == (uuid.UUID{}) {
		return fmt.Errorf("invalid revision UUID")
	}
	if r.Revision < 1 || r.CanonicalFormat != CanonicalFormat || r.Name != r.Definition.Name || r.AppVersion != r.Definition.AppVersion || r.SchemaVersion != r.Definition.SchemaVersion {
		return fmt.Errorf("revision envelope mismatch")
	}
	b, err := CanonicalBytes(r.Definition)
	if err != nil {
		return err
	}
	if r.Digest != Digest(b) {
		return fmt.Errorf("revision digest mismatch")
	}
	return nil
}
func DecodeRevision(b []byte) (ResolvedRevision, error) {
	var r ResolvedRevision
	if len(b) > MaxCanonicalBytes+4096 || !utf8.Valid(b) {
		return r, fmt.Errorf("invalid revision envelope")
	}
	// Inspect the definition before typed envelope decoding so missing fields
	// cannot silently acquire zero values. Unknown envelope keys are also rejected.
	var object map[string]json.RawMessage
	if err := jsonv2.Unmarshal(b, &object, jsontext.AllowDuplicateNames(false)); err != nil {
		return r, err
	}
	for _, k := range []string{"revision_id", "digest", "name", "app_version", "revision", "schema_version", "canonical_format", "definition"} {
		v, ok := object[k]
		if !ok || string(v) == "null" {
			return r, fmt.Errorf("missing revision field %s", k)
		}
	}
	if _, err := DecodeCanonical(object["definition"]); err != nil {
		return r, err
	}
	if err := jsonv2.Unmarshal(b, &r, jsonv2.RejectUnknownMembers(true), jsontext.AllowDuplicateNames(false)); err != nil {
		return r, err
	}
	return r, r.Verify()
}
