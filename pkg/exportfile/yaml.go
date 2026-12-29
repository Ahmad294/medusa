package exportfile

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// YAML is written and read through yaml.Node instead of Go values, so that
// a number keeps the exact digits Vault returned. Decoding into Go values
// would turn integers beyond the int64 range into floats.

var yaml11Bools = map[string]bool{
	"y": true, "yes": true, "n": true, "no": true,
	"on": true, "off": true, "true": true, "false": true,
}

var (
	jsonInt    = regexp.MustCompile(`^-?(0|[1-9][0-9]*)$`)
	jsonNumber = regexp.MustCompile(`^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?$`)
	// sexagesimal is what YAML 1.1 reads as a base-60 number: 12:30 is 750.
	sexagesimal = regexp.MustCompile(`^[-+]?[0-9]+(:[0-5]?[0-9])+$`)
)

func marshalYAML(d *Document) ([]byte, error) {
	secrets := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
	for _, s := range d.Secrets {
		data, err := toNode(s.Data)
		if err != nil {
			return nil, fmt.Errorf("secret %q: %w", s.Path, err)
		}
		entry := mapping(
			pair{"path", str(s.Path)},
			pair{"data", data},
		)
		if !s.Metadata.IsZero() {
			entry.Content = append(entry.Content, str("metadata"), metadataNode(s.Metadata))
		}
		secrets.Content = append(secrets.Content, entry)
	}

	top := mapping(
		pair{versionKey, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: strconv.Itoa(Version)}},
		pair{"root", str(d.Root)},
		pair{"secrets", secrets},
	)
	if len(d.Skipped) > 0 {
		skipped := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		for _, s := range d.Skipped {
			skipped.Content = append(skipped.Content, mapping(pair{"path", str(s.Path)}, pair{"reason", str(s.Reason)}))
		}
		top.Content = append(top.Content, str("skipped"), skipped)
	}

	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(&yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{top}}); err != nil {
		// The encoder error is not included: it can quote a value.
		return nil, errors.New("unable to encode the export as YAML")
	}
	if err := enc.Close(); err != nil {
		return nil, errors.New("unable to encode the export as YAML")
	}
	return buf.Bytes(), nil
}

// metadataNode writes every metadata field, so a file shows the complete
// settings of a secret that has any.
func metadataNode(m *Metadata) *yaml.Node {
	custom := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	if len(m.CustomMetadata) == 0 {
		custom.Style = yaml.FlowStyle
	}
	for _, k := range sortedKeys(m.CustomMetadata) {
		custom.Content = append(custom.Content, dataStr(k), dataStr(m.CustomMetadata[k]))
	}
	return mapping(
		pair{fieldMaxVersions, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: strconv.Itoa(m.MaxVersions)}},
		pair{fieldCASRequired, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: strconv.FormatBool(m.CASRequired)}},
		pair{fieldDeleteVersionAfter, str(m.DeleteVersionAfter.String())},
		pair{fieldCustomMetadata, custom},
	)
}

func str(s string) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: s}
}

// dataStr is a key or string value of secret data. The encoder quotes
// strings that YAML 1.2 would read back as another type, such as "0123" or
// "null". Strings that only YAML 1.1 reads as another type (booleans such
// as "on", base-60 numbers such as "12:30") are quoted too, for other tools
// reading the file.
func dataStr(s string) *yaml.Node {
	n := str(s)
	if yaml11Bools[strings.ToLower(s)] || sexagesimal.MatchString(s) {
		n.Style = yaml.DoubleQuotedStyle
	}
	return n
}

// pair is one key and value of a mapping node.
type pair struct {
	key   string
	value *yaml.Node
}

// mapping builds a mapping node from key/value pairs, in order.
func mapping(pairs ...pair) *yaml.Node {
	n := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	for _, p := range pairs {
		n.Content = append(n.Content, str(p.key), p.value)
	}
	return n
}

// toNode converts a secret value to a YAML node, keeping its exact type.
func toNode(v interface{}) (*yaml.Node, error) {
	switch v := v.(type) {
	case nil:
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!null", Value: "null"}, nil
	case bool:
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: strconv.FormatBool(v)}, nil
	case string:
		return dataStr(v), nil
	case json.Number:
		s := v.String()
		switch {
		case jsonInt.MatchString(s):
			return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: s}, nil
		case jsonNumber.MatchString(s):
			return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!float", Value: s}, nil
		default:
			return nil, errors.New("invalid number")
		}
	case float64:
		if math.IsInf(v, 0) || math.IsNaN(v) {
			return nil, errors.New("invalid number")
		}
		return toNode(json.Number(strconv.FormatFloat(v, 'g', -1, 64)))
	case int:
		return toNode(json.Number(strconv.Itoa(v)))
	case int64:
		return toNode(json.Number(strconv.FormatInt(v, 10)))
	case map[string]interface{}:
		n := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			child, err := toNode(v[k])
			if err != nil {
				return nil, fmt.Errorf("key %q: %w", k, err)
			}
			n.Content = append(n.Content, dataStr(k), child)
		}
		return n, nil
	case []interface{}:
		n := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		for i, e := range v {
			child, err := toNode(e)
			if err != nil {
				return nil, fmt.Errorf("item %d: %w", i+1, err)
			}
			n.Content = append(n.Content, child)
		}
		return n, nil
	default:
		return nil, fmt.Errorf("unsupported value type %T", v)
	}
}

func decodeYAML(data []byte) (interface{}, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		// Not valid YAML for this parser: leave it to the legacy importer,
		// which reports errors without quoting the data.
		return nil, ErrNotVersioned
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 {
		return nil, ErrNotVersioned
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode || !hasKey(root, versionKey) {
		return nil, ErrNotVersioned
	}
	// The decoder reads one document at a time: a second one would be
	// ignored silently.
	var next yaml.Node
	if err := dec.Decode(&next); err != io.EOF {
		return nil, errors.New("an export file must hold exactly one YAML document")
	}
	return fromNode(root)
}

func hasKey(n *yaml.Node, key string) bool {
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Kind == yaml.ScalarNode && n.Content[i].Value == key {
			return true
		}
	}
	return false
}

// fromNode converts a YAML node to a Go value with exact numbers. Errors
// name the line, never the value.
func fromNode(n *yaml.Node) (interface{}, error) {
	switch n.Kind {
	case yaml.AliasNode:
		return nil, fmt.Errorf("line %d: YAML aliases are not allowed in an export file", n.Line)
	case yaml.MappingNode:
		m := make(map[string]interface{}, len(n.Content)/2)
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, v := n.Content[i], n.Content[i+1]
			if k.Kind != yaml.ScalarNode || k.ShortTag() == "!!merge" {
				return nil, fmt.Errorf("line %d: keys must be plain strings", k.Line)
			}
			if _, dup := m[k.Value]; dup {
				return nil, fmt.Errorf("line %d: key %q appears more than once", k.Line, k.Value)
			}
			val, err := fromNode(v)
			if err != nil {
				return nil, err
			}
			m[k.Value] = val
		}
		return m, nil
	case yaml.SequenceNode:
		l := make([]interface{}, 0, len(n.Content))
		for _, c := range n.Content {
			val, err := fromNode(c)
			if err != nil {
				return nil, err
			}
			l = append(l, val)
		}
		return l, nil
	case yaml.ScalarNode:
		return scalar(n)
	default:
		return nil, fmt.Errorf("line %d: unexpected YAML node", n.Line)
	}
}

func scalar(n *yaml.Node) (interface{}, error) {
	switch n.ShortTag() {
	case "!!str", "!!timestamp":
		// A date written without quotes is kept as the text it is.
		return n.Value, nil
	case "!!null":
		return nil, nil
	case "!!bool":
		b, err := strconv.ParseBool(n.Value)
		if err != nil {
			return nil, fmt.Errorf("line %d: invalid boolean", n.Line)
		}
		return b, nil
	case "!!int", "!!float":
		// Medusa writes numbers as plain decimal digits. Other YAML forms
		// (017, 0x1F, 1_000, +5, .5) are refused rather than converted: a
		// hand-written 017 may well be meant as text.
		if jsonNumber.MatchString(n.Value) {
			return json.Number(n.Value), nil
		}
		return nil, fmt.Errorf("line %d: number must be plain decimal digits; quote it to keep it as text", n.Line)
	default:
		return nil, fmt.Errorf("line %d: unsupported YAML tag %s", n.Line, n.ShortTag())
	}
}
