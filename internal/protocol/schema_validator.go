package protocol

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

//go:embed testdata/hub-protocol-v1.schema.json
var embeddedHubProtocolSchemaJSON []byte

// schemaNode captures the exact JSON Schema Draft 2020-12 keyword subset used by
// `hub-protocol-v1.schema.json` with zero third-party dependencies.
type schemaNode struct {
	Ref                     string                 `json:"$ref"`
	Type                    any                    `json:"type"`
	Const                   any                    `json:"const"`
	HasConst                bool                   `json:"-"`
	Enum                    []any                  `json:"enum"`
	Format                  string                 `json:"format"`
	Minimum                 *float64               `json:"minimum"`
	Maximum                 *float64               `json:"maximum"`
	MinLength               *int                   `json:"minLength"`
	MaxLength               *int                   `json:"maxLength"`
	Items                   *schemaNode            `json:"items"`
	MinItems                *int                   `json:"minItems"`
	MaxItems                *int                   `json:"maxItems"`
	Properties              map[string]*schemaNode `json:"properties"`
	Required                []string               `json:"required"`
	AdditionalPropertiesRaw json.RawMessage        `json:"additionalProperties"`
	AdditionalBool          *bool                  `json:"-"`
	AdditionalSchema        *schemaNode            `json:"-"`
	OneOf                   []*schemaNode          `json:"oneOf"`
	AnyOf                   []*schemaNode          `json:"anyOf"`
	AllOf                   []*schemaNode          `json:"allOf"`
	If                      *schemaNode            `json:"if"`
	Then                    *schemaNode            `json:"then"`
	Defs                    map[string]*schemaNode `json:"$defs"`

	allowedTypes []string
}

func (n *schemaNode) UnmarshalJSON(data []byte) error {
	type alias schemaNode
	var tmp alias
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&tmp); err != nil {
		return err
	}
	*n = schemaNode(tmp)

	// Detect explicit `"const": null` vs absent `"const"`.
	var rawObj map[string]json.RawMessage
	if err := json.Unmarshal(data, &rawObj); err == nil {
		if _, ok := rawObj["const"]; ok {
			n.HasConst = true
		}
	}

	// Parse `additionalProperties` which may be either boolean or a nested schema object.
	if len(n.AdditionalPropertiesRaw) > 0 {
		trimmed := bytes.TrimSpace(n.AdditionalPropertiesRaw)
		if bytes.Equal(trimmed, []byte("true")) {
			b := true
			n.AdditionalBool = &b
		} else if bytes.Equal(trimmed, []byte("false")) {
			b := false
			n.AdditionalBool = &b
		} else if len(trimmed) > 0 && trimmed[0] == '{' {
			sub := new(schemaNode)
			if err := json.Unmarshal(trimmed, sub); err != nil {
				return fmt.Errorf("parse additionalProperties schema: %w", err)
			}
			n.AdditionalSchema = sub
		}
	}

	n.allowedTypes = normalizeSchemaTypes(n.Type)
	return nil
}

type compiledHubSchema struct {
	root          *schemaNode
	defs          map[string]*schemaNode
	payloadByType map[string]*schemaNode
}

var (
	compiledSchemaOnce sync.Once
	compiledSchemaInst *compiledHubSchema
	compiledSchemaErr  error
)

func loadCompiledHubSchema() (*compiledHubSchema, error) {
	compiledSchemaOnce.Do(func() {
		compiledSchemaInst, compiledSchemaErr = compileHubSchema(embeddedHubProtocolSchemaJSON)
	})
	return compiledSchemaInst, compiledSchemaErr
}

func compileHubSchema(raw []byte) (*compiledHubSchema, error) {
	var root schemaNode
	if err := json.Unmarshal(raw, &root); err != nil {
		return nil, fmt.Errorf("parse embedded hub protocol schema: %w", err)
	}
	cs := &compiledHubSchema{
		root:          &root,
		defs:          root.Defs,
		payloadByType: make(map[string]*schemaNode, len(root.AllOf)),
	}
	for _, rule := range root.AllOf {
		if rule == nil || rule.If == nil || rule.Then == nil {
			continue
		}
		typeProp := rule.If.Properties["type"]
		if typeProp == nil || !typeProp.HasConst {
			continue
		}
		msgType, ok := typeProp.Const.(string)
		if !ok || msgType == "" {
			continue
		}
		if payloadDef := rule.Then.Properties["payload"]; payloadDef != nil {
			cs.payloadByType[msgType] = payloadDef
		}
	}
	return cs, nil
}

// canonicalEnvelopeType normalizes Milestone 1 wire aliases onto their canonical
// Hub Protocol v1 schema discriminator.
func canonicalEnvelopeType(msgType string) string {
	switch strings.TrimSpace(msgType) {
	case TypeApprovalRequest:
		return TypeApprovalRequested
	case TypeApprovalDecision:
		return TypeApprovalDecide
	case TypeSessionPrompt:
		return TypePromptSend
	case TypeSessionDispatch:
		return TypeSendToSession
	default:
		return strings.TrimSpace(msgType)
	}
}

// ValidatePayload strictly validates a raw JSON payload against the embedded
// Hub Protocol v1 SoT schema (`hub-protocol-v1.schema.json`) for msgType.
// Milestone 1 aliases (such as `approval.request`) are normalized to their
// canonical schema type before validation.
func ValidatePayload(msgType string, rawPayload json.RawMessage) error {
	if len(bytes.TrimSpace(rawPayload)) == 0 {
		return fmt.Errorf("missing payload for %s", msgType)
	}
	cs, err := loadCompiledHubSchema()
	if err != nil {
		return fmt.Errorf("load hub protocol schema: %w", err)
	}
	canonical := canonicalEnvelopeType(msgType)
	def, ok := cs.payloadByType[canonical]
	if !ok {
		return fmt.Errorf("no schema payload definition for message type %q", msgType)
	}
	val, err := decodeJSONValue(rawPayload)
	if err != nil {
		return fmt.Errorf("decode %s payload: %w", msgType, err)
	}
	if err := cs.validateValue(def, val, canonical+".payload"); err != nil {
		return fmt.Errorf("%s failed SoT schema validation: %w", msgType, err)
	}
	return nil
}

func decodeJSONValue(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var val any
	if err := dec.Decode(&val); err != nil {
		return nil, err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, fmt.Errorf("unexpected trailing data in JSON payload")
	}
	return val, nil
}

func (cs *compiledHubSchema) resolve(node *schemaNode) (*schemaNode, error) {
	if node == nil || node.Ref == "" {
		return node, nil
	}
	const prefix = "#/$defs/"
	if !strings.HasPrefix(node.Ref, prefix) {
		return nil, fmt.Errorf("unsupported schema $ref %q", node.Ref)
	}
	name := node.Ref[len(prefix):]
	resolved, ok := cs.defs[name]
	if !ok {
		return nil, fmt.Errorf("unresolved schema $ref %q", node.Ref)
	}
	return resolved, nil
}

func (cs *compiledHubSchema) validateDefByName(defName string, val any, path string) error {
	def, ok := cs.defs[defName]
	if !ok {
		return fmt.Errorf("schema missing $defs.%s", defName)
	}
	return cs.validateValue(def, val, path)
}

func (cs *compiledHubSchema) validateEnvelopeValue(obj map[string]any, path string) error {
	return cs.validateValue(cs.root, obj, path)
}

func (cs *compiledHubSchema) validateValue(node *schemaNode, val any, path string) error {
	if node == nil {
		return nil
	}
	if node.Ref != "" {
		resolved, err := cs.resolve(node)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		if err := cs.validateValue(resolved, val, path); err != nil {
			return err
		}
	}

	if len(node.OneOf) > 0 {
		matches := 0
		var lastErr error
		for _, sub := range node.OneOf {
			if err := cs.validateValue(sub, val, path); err == nil {
				matches++
			} else {
				lastErr = err
			}
		}
		if matches == 0 {
			return fmt.Errorf("%s: did not match any oneOf branch (%v)", path, lastErr)
		}
		if matches > 1 {
			return fmt.Errorf("%s: matched %d oneOf branches, expected exactly 1", path, matches)
		}
	}

	if len(node.AnyOf) > 0 {
		matched := false
		var lastErr error
		for _, sub := range node.AnyOf {
			if err := cs.validateValue(sub, val, path); err == nil {
				matched = true
				break
			} else {
				lastErr = err
			}
		}
		if !matched {
			return fmt.Errorf("%s: did not match any anyOf branch (%v)", path, lastErr)
		}
	}

	for _, sub := range node.AllOf {
		if sub == nil {
			continue
		}
		if sub.If != nil {
			if cs.validateValue(sub.If, val, path) == nil && sub.Then != nil {
				if err := cs.validateValue(sub.Then, val, path); err != nil {
					return err
				}
			}
			continue
		}
		if err := cs.validateValue(sub, val, path); err != nil {
			return err
		}
	}

	if node.HasConst && !jsonValuesEqual(val, node.Const) {
		return fmt.Errorf("%s: got %s, want const %s", path, truncateErrorValue(val), truncateErrorValue(node.Const))
	}

	if len(node.Enum) > 0 {
		matched := false
		for _, allowed := range node.Enum {
			if jsonValuesEqual(val, allowed) {
				matched = true
				break
			}
		}
		if !matched {
			return fmt.Errorf("%s: value %s not in enum %v", path, truncateErrorValue(val), node.Enum)
		}
	}

	actualType, numVal, hasNum := classifyJSONValue(val)
	if len(node.allowedTypes) > 0 {
		typeOK := false
		for _, allowed := range node.allowedTypes {
			if allowed == actualType || (allowed == "number" && actualType == "integer") {
				typeOK = true
				break
			}
		}
		if !typeOK {
			return fmt.Errorf("%s: type mismatch got %s, want %v", path, actualType, node.allowedTypes)
		}
	}

	switch actualType {
	case "string":
		s := val.(string)
		if node.MinLength != nil && utf8.RuneCountInString(s) < *node.MinLength {
			return fmt.Errorf("%s: string length < minLength %d", path, *node.MinLength)
		}
		if node.MaxLength != nil && utf8.RuneCountInString(s) > *node.MaxLength {
			return fmt.Errorf("%s: string length > maxLength %d", path, *node.MaxLength)
		}
		switch node.Format {
		case "date-time":
			if _, err := time.Parse(time.RFC3339Nano, s); err != nil {
				return fmt.Errorf("%s: invalid date-time %q (want RFC3339)", path, truncateErrorString(s))
			}
		case "uri":
			u, err := url.Parse(s)
			if err != nil || u.Scheme == "" {
				return fmt.Errorf("%s: invalid uri %q", path, truncateErrorString(s))
			}
		}
	case "integer", "number":
		if hasNum {
			if node.Minimum != nil && numVal < *node.Minimum {
				return fmt.Errorf("%s: value %s < minimum %v", path, truncateErrorValue(val), *node.Minimum)
			}
			if node.Maximum != nil && numVal > *node.Maximum {
				return fmt.Errorf("%s: value %s > maximum %v", path, truncateErrorValue(val), *node.Maximum)
			}
		}
	case "object":
		obj, ok := val.(map[string]any)
		if !ok {
			return nil
		}
		for _, req := range node.Required {
			if _, present := obj[req]; !present {
				return fmt.Errorf("%s: missing required property %q", path, req)
			}
		}
		for k, v := range obj {
			if propDef, allowed := node.Properties[k]; allowed {
				if err := cs.validateValue(propDef, v, path+"."+k); err != nil {
					return err
				}
				continue
			}
			if node.AdditionalBool != nil && !*node.AdditionalBool {
				return fmt.Errorf("%s: unexpected property %q (additionalProperties=false)", path, truncateErrorString(k))
			}
			if node.AdditionalSchema != nil {
				if err := cs.validateValue(node.AdditionalSchema, v, path+"."+k); err != nil {
					return err
				}
			}
		}
	case "array":
		arr, ok := val.([]any)
		if !ok {
			return nil
		}
		if node.MinItems != nil && len(arr) < *node.MinItems {
			return fmt.Errorf("%s: array length %d < minItems %d", path, len(arr), *node.MinItems)
		}
		if node.MaxItems != nil && len(arr) > *node.MaxItems {
			return fmt.Errorf("%s: array length %d > maxItems %d", path, len(arr), *node.MaxItems)
		}
		if node.Items != nil {
			for i, item := range arr {
				if err := cs.validateValue(node.Items, item, fmt.Sprintf("%s[%d]", path, i)); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func normalizeSchemaTypes(raw any) []string {
	switch t := raw.(type) {
	case string:
		return []string{t}
	case []any:
		out := make([]string, 0, len(t))
		for _, item := range t {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

func classifyJSONValue(v any) (kind string, num float64, isNum bool) {
	switch x := v.(type) {
	case nil:
		return "null", 0, false
	case bool:
		return "boolean", 0, false
	case string:
		return "string", 0, false
	case json.Number:
		s := x.String()
		f, err := strconv.ParseFloat(s, 64)
		if err != nil {
			return "number", 0, false
		}
		if _, err := strconv.ParseInt(s, 10, 64); err == nil {
			return "integer", f, true
		}
		if !math.IsNaN(f) && !math.IsInf(f, 0) && math.Trunc(f) == f {
			return "integer", f, true
		}
		return "number", f, true
	case float64:
		if !math.IsNaN(x) && !math.IsInf(x, 0) && math.Trunc(x) == x {
			return "integer", x, true
		}
		return "number", x, true
	case []any:
		return "array", 0, false
	case map[string]any:
		return "object", 0, false
	default:
		return fmt.Sprintf("%T", v), 0, false
	}
}

func jsonValuesEqual(a, b any) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	if af, aOK := asFloat64(a); aOK {
		if bf, bOK := asFloat64(b); bOK {
			return af == bf
		}
		return false
	}
	switch x := a.(type) {
	case bool:
		y, ok := b.(bool)
		return ok && x == y
	case string:
		y, ok := b.(string)
		return ok && x == y
	default:
		return fmt.Sprintf("%v", a) == fmt.Sprintf("%v", b)
	}
}

func asFloat64(v any) (float64, bool) {
	switch x := v.(type) {
	case json.Number:
		f, err := x.Float64()
		return f, err == nil
	case float64:
		return x, true
	case int:
		return float64(x), true
	case int64:
		return float64(x), true
	default:
		return 0, false
	}
}

const maxErrorValueRunes = 160

func truncateErrorString(s string) string {
	if utf8.RuneCountInString(s) <= maxErrorValueRunes {
		return s
	}
	var b strings.Builder
	b.Grow(maxErrorValueRunes + 3)
	n := 0
	for _, r := range s {
		if n >= maxErrorValueRunes {
			break
		}
		b.WriteRune(r)
		n++
	}
	b.WriteString("...")
	return b.String()
}

func truncateErrorValue(v any) string {
	switch x := v.(type) {
	case nil:
		return "<nil>"
	case string:
		return truncateErrorString(x)
	case bool, json.Number, float64, int, int64:
		return truncateErrorString(fmt.Sprintf("%v", x))
	case []any:
		return fmt.Sprintf("<array len=%d>", len(x))
	case map[string]any:
		return fmt.Sprintf("<object keys=%d>", len(x))
	default:
		return truncateErrorString(fmt.Sprintf("%v", x))
	}
}
