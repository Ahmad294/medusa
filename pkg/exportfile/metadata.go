package exportfile

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"time"
	"unicode"
)

// Metadata is the KV v2 metadata of a secret that Medusa migrates: its
// settings and custom metadata. The version history is not migrated. The
// zero value is what a new secret has: the mount's defaults and no custom
// metadata.
type Metadata struct {
	// MaxVersions is the number of versions kept; 0 uses the mount's
	// setting.
	MaxVersions int
	// CASRequired makes every write to the secret use check-and-set.
	CASRequired bool
	// DeleteVersionAfter deletes each version this long after it was
	// written; 0 uses the mount's setting.
	DeleteVersionAfter time.Duration
	// CustomMetadata holds the secret's custom key/value pairs.
	CustomMetadata map[string]string
}

// The metadata fields, as Vault and the export file name them.
const (
	fieldMaxVersions        = "max_versions"
	fieldCASRequired        = "cas_required"
	fieldDeleteVersionAfter = "delete_version_after"
	fieldCustomMetadata     = "custom_metadata"
)

// IsZero reports whether m has only defaults. A nil Metadata is zero.
func (m *Metadata) IsZero() bool {
	return m == nil || (m.MaxVersions == 0 && !m.CASRequired && m.DeleteVersionAfter == 0 && len(m.CustomMetadata) == 0)
}

// MetadataDiff returns the sorted names of the fields in which a and b
// differ. nil is the same as zero.
func MetadataDiff(a, b *Metadata) []string {
	if a == nil {
		a = &Metadata{}
	}
	if b == nil {
		b = &Metadata{}
	}
	var fields []string
	if a.CASRequired != b.CASRequired {
		fields = append(fields, fieldCASRequired)
	}
	if !sameStrings(a.CustomMetadata, b.CustomMetadata) {
		fields = append(fields, fieldCustomMetadata)
	}
	if a.DeleteVersionAfter != b.DeleteVersionAfter {
		fields = append(fields, fieldDeleteVersionAfter)
	}
	if a.MaxVersions != b.MaxVersions {
		fields = append(fields, fieldMaxVersions)
	}
	return fields
}

func sameStrings(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			return false
		}
	}
	return true
}

// MetadataFromServer reads the migrated fields from a KV v2 metadata
// response. Other fields, such as the version list, are ignored.
func MetadataFromServer(data map[string]interface{}) (*Metadata, error) {
	return metadataFromMap(data, false)
}

// metadataFromMap reads metadata fields. With strict, as for export files,
// any other field is refused, and missing fields are defaults.
func metadataFromMap(fields map[string]interface{}, strict bool) (*Metadata, error) {
	m := &Metadata{}
	for k, v := range fields {
		var err error
		switch k {
		case fieldMaxVersions:
			m.MaxVersions, err = maxVersions(v)
		case fieldCASRequired:
			if v != nil {
				b, ok := v.(bool)
				if !ok {
					err = errors.New("must be true or false")
				}
				m.CASRequired = b
			}
		case fieldDeleteVersionAfter:
			m.DeleteVersionAfter, err = duration(v)
		case fieldCustomMetadata:
			m.CustomMetadata, err = stringMap(v)
			if err == nil && strict {
				// Refused here, the file is rejected before anything is
				// written; refused by the server, a value would be left
				// on the target without its metadata.
				if err := checkCustomMetadata(m.CustomMetadata); err != nil {
					return nil, fmt.Errorf("metadata field %q: %w", k, err)
				}
			}
		default:
			if strict {
				return nil, fmt.Errorf("unknown metadata field %q", k)
			}
		}
		if err != nil {
			return nil, fmt.Errorf("metadata field %q %w", k, err)
		}
	}
	return m, nil
}

func maxVersions(v interface{}) (int, error) {
	if v == nil {
		return 0, nil
	}
	var s string
	switch n := v.(type) {
	case json.Number:
		s = n.String()
	case int:
		s = strconv.Itoa(n)
	default:
		return 0, errors.New("must be a whole number")
	}
	i, err := strconv.ParseInt(s, 10, 64)
	if err != nil || i < 0 || i > math.MaxInt32 {
		return 0, errors.New("must be a whole number from 0 to 2147483647")
	}
	return int(i), nil
}

func duration(v interface{}) (time.Duration, error) {
	if v == nil {
		return 0, nil
	}
	s, ok := v.(string)
	if !ok {
		return 0, errors.New(`must be a duration such as "720h0m0s"`)
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 {
		return 0, errors.New(`must be a duration such as "720h0m0s"`)
	}
	return d, nil
}

func stringMap(v interface{}) (map[string]string, error) {
	if v == nil {
		return nil, nil
	}
	in, ok := v.(map[string]interface{})
	if !ok {
		return nil, errors.New("must be a map of strings")
	}
	if len(in) == 0 {
		return nil, nil
	}
	out := make(map[string]string, len(in))
	for k, val := range in {
		s, ok := val.(string)
		if !ok {
			return nil, errors.New("must be a map of strings")
		}
		out[k] = s
	}
	return out, nil
}

// The limits Vault and OpenBao enforce on custom metadata. Lengths are in
// bytes, and empty keys and values are refused.
const (
	maxCustomMetadataKeys     = 64
	maxCustomMetadataKeyLen   = 128
	maxCustomMetadataValueLen = 512
)

// checkCustomMetadata applies the server limits to custom metadata, so a
// file the server would refuse is refused before anything is written.
// Errors name the key, never the value.
func checkCustomMetadata(m map[string]string) error {
	if len(m) > maxCustomMetadataKeys {
		return fmt.Errorf("has %d keys, at most %d are allowed", len(m), maxCustomMetadataKeys)
	}
	for _, k := range sortedKeys(m) {
		v := m[k]
		switch {
		case k == "":
			return errors.New("has an empty key")
		case len(k) > maxCustomMetadataKeyLen:
			return fmt.Errorf("key %q... is longer than %d bytes", k[:32], maxCustomMetadataKeyLen)
		case !printable(k):
			return fmt.Errorf("key %q contains a character that is not printable", k)
		case v == "":
			return fmt.Errorf("value for key %q is empty", k)
		case len(v) > maxCustomMetadataValueLen:
			return fmt.Errorf("value for key %q is longer than %d bytes", k, maxCustomMetadataValueLen)
		case !printable(v):
			return fmt.Errorf("value for key %q contains a character that is not printable", k)
		}
	}
	return nil
}

func printable(s string) bool {
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

// sortedKeys returns the keys of m in order.
func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
