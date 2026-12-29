// Package exportfile reads and writes Medusa's export file format.
//
// Format version 2 is a flat list of secrets, each with its full path below
// the mount, plus the secrets that were left out:
//
//	medusa_export: 2
//	root: app
//	secrets:
//	  - path: app/db
//	    data:
//	      password: hunter2
//	      port: 5432
//	    metadata:
//	      max_versions: 5
//	      cas_required: false
//	      delete_version_after: 0s
//	      custom_metadata:
//	        owner: payments
//	skipped:
//	  - path: app/old
//	    reason: latest version is deleted
//
// Because every secret carries its own path, a secret and a folder with the
// same name, empty secrets and keys of any name round-trip unchanged. Values
// keep their JSON types exactly: numbers are written with the digits Vault
// returned, null stays null, and nested objects and lists stay nested.
//
// Reading is strict. Unknown fields, duplicate paths and newer format
// versions are refused, so data that this version of Medusa does not
// understand is never silently ignored.
package exportfile

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"unicode"
)

// Version is the format version this package writes.
const Version = 2

// versionKey is the top-level key that marks a version 2 or later file.
const versionKey = "medusa_export"

// ErrNotVersioned means the data has no format version: it is a legacy
// nested export, to be read by the legacy importer.
var ErrNotVersioned = errors.New("not a versioned Medusa export")

// Document is the content of an export file.
type Document struct {
	// Root is the path below the mount that was exported: a folder, a
	// single secret, or "" for the whole mount. HasRoot is false when a
	// file does not say, so the extent of the export is unknown.
	Root    string
	HasRoot bool
	Secrets []Secret
	// Skipped lists secrets that exist but were not exported, such as
	// secrets whose latest version is deleted.
	Skipped []Skipped
}

// Secret is one secret and its full path below the mount.
type Secret struct {
	Path string
	// Data holds the secret's keys. Values are string, bool, nil,
	// json.Number, map[string]interface{} or []interface{}.
	Data map[string]interface{}
	// Metadata is the secret's KV v2 metadata, or nil when it has only
	// defaults. Files carry it only when it is not zero.
	Metadata *Metadata
}

// Skipped is a secret that was left out of the export, and why.
type Skipped struct {
	Path   string
	Reason string
}

// Sort orders secrets and skipped entries by path.
func (d *Document) Sort() {
	sort.Slice(d.Secrets, func(i, j int) bool { return d.Secrets[i].Path < d.Secrets[j].Path })
	sort.Slice(d.Skipped, func(i, j int) bool { return d.Skipped[i].Path < d.Skipped[j].Path })
}

// Marshal encodes d as "yaml" or "json".
func Marshal(d *Document, format string) ([]byte, error) {
	switch format {
	case "yaml":
		return marshalYAML(d)
	case "json":
		return marshalJSON(d)
	default:
		return nil, fmt.Errorf("invalid export format %q: available formats are yaml and json", format)
	}
}

// Unmarshal decodes a YAML or JSON export file. It returns ErrNotVersioned
// for data without a format version.
func Unmarshal(data []byte) (*Document, error) {
	var tree interface{}
	var err error
	if json.Valid(data) {
		tree, err = decodeJSON(data)
	} else {
		tree, err = decodeYAML(data)
	}
	if err != nil {
		return nil, err
	}

	top, ok := tree.(map[string]interface{})
	if !ok {
		return nil, ErrNotVersioned
	}
	if _, ok := top[versionKey]; !ok {
		return nil, ErrNotVersioned
	}
	return fromTree(top)
}

// fromTree checks the structure of a decoded file strictly. Error messages
// name fields and positions, never values.
func fromTree(top map[string]interface{}) (*Document, error) {
	for k := range top {
		switch k {
		case versionKey, "root", "secrets", "skipped":
		default:
			return nil, fmt.Errorf("unknown top-level field %q", k)
		}
	}

	if err := checkVersion(top[versionKey]); err != nil {
		return nil, err
	}

	d := &Document{}
	if raw, present := top["root"]; present {
		root, ok := raw.(string)
		if !ok {
			return nil, errors.New(`"root" must be a string`)
		}
		d.Root, d.HasRoot = strings.Trim(root, "/"), true
		if d.Root != "" && !validRoot(d.Root) {
			return nil, errors.New(`"root" is not a valid path`)
		}
	}
	// Every listed path must be below root, or verify looks in the wrong
	// place.
	inRoot := func(p string) error {
		if d.Root == "" || p == d.Root || strings.HasPrefix(p, d.Root+"/") {
			return nil
		}
		return fmt.Errorf(`secret path %q is outside "root"`, p)
	}
	secrets, ok := top["secrets"].([]interface{})
	if !ok {
		return nil, errors.New(`"secrets" must be a list`)
	}
	seen := make(map[string]bool, len(secrets))
	for i, item := range secrets {
		fields, err := entry(item, "secrets", i, "path", "data", "metadata")
		if err != nil {
			return nil, err
		}
		p, err := entryPath(fields, "secrets", i)
		if err != nil {
			return nil, err
		}
		if seen[p] {
			return nil, fmt.Errorf("secret path %q appears more than once", p)
		}
		if err := inRoot(p); err != nil {
			return nil, err
		}
		seen[p] = true
		data, ok := fields["data"].(map[string]interface{})
		if !ok {
			return nil, fmt.Errorf("secret %q: \"data\" must be a map", p)
		}
		var md *Metadata
		if raw := fields["metadata"]; raw != nil {
			m, ok := raw.(map[string]interface{})
			if !ok {
				return nil, fmt.Errorf("secret %q: \"metadata\" must be a map", p)
			}
			if md, err = metadataFromMap(m, true); err != nil {
				return nil, fmt.Errorf("secret %q: %w", p, err)
			}
			if md.IsZero() {
				md = nil
			}
		}
		d.Secrets = append(d.Secrets, Secret{Path: p, Data: data, Metadata: md})
	}

	if raw, present := top["skipped"]; present && raw != nil {
		skipped, ok := raw.([]interface{})
		if !ok {
			return nil, errors.New(`"skipped" must be a list`)
		}
		for i, item := range skipped {
			fields, err := entry(item, "skipped", i, "path", "reason")
			if err != nil {
				return nil, err
			}
			p, err := entryPath(fields, "skipped", i)
			if err != nil {
				return nil, err
			}
			if seen[p] {
				return nil, fmt.Errorf(`secret path %q is listed under both "secrets" and "skipped"`, p)
			}
			if err := inRoot(p); err != nil {
				return nil, err
			}
			reason, _ := fields["reason"].(string)
			d.Skipped = append(d.Skipped, Skipped{Path: p, Reason: reason})
		}
	}
	return d, nil
}

// validRoot reports whether root, trimmed of "/", is a usable path: no
// empty, "." or ".." segment and no control character.
func validRoot(root string) bool {
	for _, seg := range strings.Split(root, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	for _, r := range root {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func checkVersion(v interface{}) error {
	n, ok := v.(json.Number)
	if !ok {
		return fmt.Errorf("%q must be a number", versionKey)
	}
	switch s := n.String(); s {
	case "2":
		return nil
	case "0", "1":
		return fmt.Errorf("unsupported %s version %s", versionKey, s)
	default:
		return fmt.Errorf("export format version %s is newer than this Medusa supports (%d): upgrade Medusa", s, Version)
	}
}

// entry checks that item is a map with only the allowed fields.
func entry(item interface{}, list string, i int, allowed ...string) (map[string]interface{}, error) {
	fields, ok := item.(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("%s entry %d must be a map", list, i+1)
	}
	for k := range fields {
		known := false
		for _, a := range allowed {
			if k == a {
				known = true
			}
		}
		if !known {
			return nil, fmt.Errorf("%s entry %d: unknown field %q", list, i+1, k)
		}
	}
	return fields, nil
}

func entryPath(fields map[string]interface{}, list string, i int) (string, error) {
	p, ok := fields["path"].(string)
	p = strings.Trim(p, "/")
	if !ok || p == "" {
		return "", fmt.Errorf("%s entry %d: \"path\" must be a non-empty string", list, i+1)
	}
	return p, nil
}

// --------------------------------------------------------------- JSON

func marshalJSON(d *Document) ([]byte, error) {
	type metadata struct {
		MaxVersions        int               `json:"max_versions"`
		CASRequired        bool              `json:"cas_required"`
		DeleteVersionAfter string            `json:"delete_version_after"`
		CustomMetadata     map[string]string `json:"custom_metadata"`
	}
	type secret struct {
		Path     string                 `json:"path"`
		Data     map[string]interface{} `json:"data"`
		Metadata *metadata              `json:"metadata,omitempty"`
	}
	type skipped struct {
		Path   string `json:"path"`
		Reason string `json:"reason"`
	}
	out := struct {
		Version int       `json:"medusa_export"`
		Root    string    `json:"root"`
		Secrets []secret  `json:"secrets"`
		Skipped []skipped `json:"skipped,omitempty"`
	}{Version: Version, Root: d.Root, Secrets: []secret{}}
	for _, s := range d.Secrets {
		data := s.Data
		if data == nil {
			data = map[string]interface{}{}
		}
		var md *metadata
		if !s.Metadata.IsZero() {
			custom := s.Metadata.CustomMetadata
			if custom == nil {
				custom = map[string]string{}
			}
			md = &metadata{s.Metadata.MaxVersions, s.Metadata.CASRequired, s.Metadata.DeleteVersionAfter.String(), custom}
		}
		out.Secrets = append(out.Secrets, secret{s.Path, data, md})
	}
	for _, s := range d.Skipped {
		out.Skipped = append(out.Skipped, skipped(s))
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		// The encoder error is not included: it can quote a value.
		return nil, errors.New("unable to encode the export as JSON")
	}
	return buf.Bytes(), nil
}

func decodeJSON(data []byte) (interface{}, error) {
	if err := checkJSONDuplicates(data); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var tree interface{}
	if err := dec.Decode(&tree); err != nil {
		return nil, errors.New("invalid JSON export data (details withheld: they may contain secret values)")
	}
	return tree, nil
}

// checkJSONDuplicates refuses objects with a key that appears twice. The
// standard decoder would silently keep the last value.
func checkJSONDuplicates(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	type frame struct {
		object bool
		keys   map[string]bool
		expect bool // next token in an object is a key
	}
	var stack []*frame
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return errors.New("invalid JSON export data (details withheld: they may contain secret values)")
		}
		var top *frame
		if len(stack) > 0 {
			top = stack[len(stack)-1]
		}
		if top != nil && top.object && top.expect {
			if key, ok := tok.(string); ok {
				if top.keys[key] {
					return fmt.Errorf("JSON object key %q appears more than once", key)
				}
				top.keys[key] = true
				top.expect = false
				continue
			}
		}
		switch tok {
		case json.Delim('{'):
			stack = append(stack, &frame{object: true, keys: map[string]bool{}, expect: true})
			continue
		case json.Delim('['):
			stack = append(stack, &frame{})
			continue
		case json.Delim('}'), json.Delim(']'):
			stack = stack[:len(stack)-1]
		}
		// A value ended: an enclosing object expects a key next.
		if len(stack) > 0 && stack[len(stack)-1].object {
			stack[len(stack)-1].expect = true
		}
	}
}
