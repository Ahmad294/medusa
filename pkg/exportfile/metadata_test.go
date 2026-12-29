package exportfile

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

func withMetadata() *Document {
	return &Document{Root: "app", Secrets: []Secret{
		{Path: "app/a", Data: map[string]interface{}{"k": "v"}, Metadata: &Metadata{
			MaxVersions: 5, CASRequired: true, DeleteVersionAfter: 720 * time.Hour,
			CustomMetadata: map[string]string{"owner": "payments", "team": "core", "on": "yes", "window": "12:30"},
		}},
		{Path: "app/b", Data: map[string]interface{}{"k": "v"}, Metadata: &Metadata{MaxVersions: 3}},
		{Path: "app/c", Data: map[string]interface{}{"k": "v"}},
	}}
}

func TestMetadataYAML(t *testing.T) {
	out, err := Marshal(withMetadata(), "yaml")
	if err != nil {
		t.Fatal(err)
	}
	want := `medusa_export: 2
root: app
secrets:
  - path: app/a
    data:
      k: v
    metadata:
      max_versions: 5
      cas_required: true
      delete_version_after: 720h0m0s
      custom_metadata:
        "on": "yes"
        owner: payments
        team: core
        window: "12:30"
  - path: app/b
    data:
      k: v
    metadata:
      max_versions: 3
      cas_required: false
      delete_version_after: 0s
      custom_metadata: {}
  - path: app/c
    data:
      k: v
`
	if string(out) != want {
		t.Fatalf("unexpected YAML:\n%s", out)
	}
}

func TestMetadataJSON(t *testing.T) {
	out, err := Marshal(&Document{Secrets: []Secret{{Path: "b", Data: map[string]interface{}{}, Metadata: &Metadata{MaxVersions: 3}}}}, "json")
	if err != nil {
		t.Fatal(err)
	}
	want := `{
  "medusa_export": 2,
  "root": "",
  "secrets": [
    {
      "path": "b",
      "data": {},
      "metadata": {
        "max_versions": 3,
        "cas_required": false,
        "delete_version_after": "0s",
        "custom_metadata": {}
      }
    }
  ]
}
`
	if string(out) != want {
		t.Fatalf("unexpected JSON:\n%s", out)
	}
}

func TestMetadataRoundTrip(t *testing.T) {
	for _, format := range []string{"yaml", "json"} {
		in := withMetadata()
		out, err := Marshal(in, format)
		if err != nil {
			t.Fatal(err)
		}
		doc, err := Unmarshal(out)
		if err != nil {
			t.Fatalf("%s: %v", format, err)
		}
		for i, s := range doc.Secrets {
			if !reflect.DeepEqual(s.Metadata, in.Secrets[i].Metadata) {
				t.Fatalf("%s: %s metadata %+v, want %+v", format, s.Path, s.Metadata, in.Secrets[i].Metadata)
			}
		}
	}
}

func TestZeroMetadataIsOmitted(t *testing.T) {
	// Written explicitly with defaults, it reads as no metadata, and a
	// partial block takes defaults for the missing fields.
	doc, err := Unmarshal([]byte("medusa_export: 2\nsecrets:\n  - path: a\n    data: {}\n    metadata:\n      max_versions: 0\n      custom_metadata: {}\n  - path: b\n    data: {}\n    metadata:\n      delete_version_after: 1h\n"))
	if err != nil {
		t.Fatal(err)
	}
	if doc.Secrets[0].Metadata != nil {
		t.Fatalf("zero metadata kept: %+v", doc.Secrets[0].Metadata)
	}
	if want := (&Metadata{DeleteVersionAfter: time.Hour}); !reflect.DeepEqual(doc.Secrets[1].Metadata, want) {
		t.Fatalf("got %+v", doc.Secrets[1].Metadata)
	}
	out, _ := Marshal(&Document{Secrets: []Secret{{Path: "a", Data: map[string]interface{}{}, Metadata: &Metadata{}}}}, "yaml")
	if string(out) != "medusa_export: 2\nroot: \"\"\nsecrets:\n  - path: a\n    data: {}\n" {
		t.Fatalf("zero metadata written:\n%s", out)
	}
}

func TestMetadataFromServer(t *testing.T) {
	// A Vault 1.18 response: other fields are ignored, null is no custom
	// metadata.
	md, err := MetadataFromServer(map[string]interface{}{
		"cas_required": false, "created_time": "2026-12-23T16:31:39Z", "current_version": json.Number("4"),
		"custom_metadata": nil, "delete_version_after": "0s", "max_versions": json.Number("0"),
		"oldest_version": json.Number("0"), "updated_time": "2026-12-23T16:31:39Z", "versions": map[string]interface{}{},
	})
	if err != nil || !md.IsZero() {
		t.Fatalf("got %+v, %v", md, err)
	}
}

func TestMetadataDiff(t *testing.T) {
	a := &Metadata{MaxVersions: 5, CustomMetadata: map[string]string{"o": "x"}}
	if d := MetadataDiff(a, &Metadata{MaxVersions: 5, CustomMetadata: map[string]string{"o": "x"}}); d != nil {
		t.Fatalf("equal metadata differs: %v", d)
	}
	if d := MetadataDiff(nil, &Metadata{}); d != nil {
		t.Fatalf("nil and zero differ: %v", d)
	}
	if d := MetadataDiff(a, &Metadata{CASRequired: true, CustomMetadata: map[string]string{"o": "y"}}); !reflect.DeepEqual(d, []string{"cas_required", "custom_metadata", "max_versions"}) {
		t.Fatalf("got %v", d)
	}
}

func TestCustomMetadataServerLimits(t *testing.T) {
	file := func(custom map[string]interface{}) []byte {
		b, err := json.Marshal(map[string]interface{}{
			"medusa_export": 2,
			"secrets":       []interface{}{map[string]interface{}{"path": "a", "data": map[string]interface{}{}, "metadata": map[string]interface{}{"custom_metadata": custom}}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	keys := func(n int) map[string]interface{} {
		m := map[string]interface{}{}
		for i := 0; i < n; i++ {
			m[fmt.Sprintf("k%02d", i)] = "v"
		}
		return m
	}
	const secret = "VALUE-NOT-SHOWN"
	accepted := map[string]map[string]interface{}{
		"64 keys":                keys(64),
		"key of 128 bytes":       {strings.Repeat("k", 128): "v"},
		"value of 512 bytes":     {"k": strings.Repeat("v", 512)},
		"multibyte 512 bytes":    {"k": strings.Repeat("€", 170) + "ab"},
		"space and letters":      {"k": "a b äö"},
		"key of 128 bytes multi": {strings.Repeat("é", 64): "v"},
	}
	for name, custom := range accepted {
		if _, err := Unmarshal(file(custom)); err != nil {
			t.Errorf("%s: refused: %v", name, err)
		}
	}
	refused := map[string]struct {
		custom map[string]interface{}
		want   string
	}{
		"65 keys":               {keys(65), `has 65 keys, at most 64 are allowed`},
		"key of 129 bytes":      {map[string]interface{}{strings.Repeat("k", 129): secret}, `key "` + strings.Repeat("k", 32) + `"... is longer than 128 bytes`},
		"empty key":             {map[string]interface{}{"": secret}, `has an empty key`},
		"value of 513 bytes":    {map[string]interface{}{"note": secret + strings.Repeat("v", 513-len(secret))}, `value for key "note" is longer than 512 bytes`},
		"multibyte 513 bytes":   {map[string]interface{}{"note": strings.Repeat("€", 171)}, `value for key "note" is longer than 512 bytes`},
		"empty value":           {map[string]interface{}{"note": ""}, `value for key "note" is empty`},
		"control char in value": {map[string]interface{}{"note": secret + "\x01"}, `value for key "note" contains a character that is not printable`},
		"newline in value":      {map[string]interface{}{"note": secret + "\n"}, `value for key "note" contains a character that is not printable`},
		"zero-width in value":   {map[string]interface{}{"note": secret + "\u200b"}, `value for key "note" contains a character that is not printable`},
		"control char in key":   {map[string]interface{}{"no\x01te": secret}, `key "no\x01te" contains a character that is not printable`},
	}
	for name, c := range refused {
		_, err := Unmarshal(file(c.custom))
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if !strings.Contains(err.Error(), `metadata field "custom_metadata": `+c.want) {
			t.Errorf("%s: unexpected error %v", name, err)
		}
		if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "vvvv") || strings.Contains(err.Error(), "€") {
			t.Errorf("%s: the value is in the error: %v", name, err)
		}
	}
}
