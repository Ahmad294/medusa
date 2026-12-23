package exportfile

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
)

// tricky holds values that a lossy format would change.
func tricky() *Document {
	return &Document{
		Root:    "app",
		HasRoot: true,
		Secrets: []Secret{
			{Path: "app/both", Data: map[string]interface{}{"child": "scalar", "k": "v"}},
			{Path: "app/both/child", Data: map[string]interface{}{"z": "in-child"}},
			{Path: "app/empty", Data: map[string]interface{}{}},
			{Path: "app/types", Data: map[string]interface{}{
				"big":         json.Number("12345678901234567890"),
				"huge":        json.Number("123456789012345678901234567890"),
				"neg":         json.Number("-7"),
				"float":       json.Number("1.5"),
				"exp":         json.Number("1e+300"),
				"bool":        true,
				"null":        nil,
				"str_num":     "0123",
				"str_int":     "42",
				"str_float":   "1.5",
				"word_on":     "on",
				"word_yes":    "yes",
				"word_off":    "Off",
				"word_y":      "y",
				"word_true":   "true",
				"word_null":   "null",
				"tilde":       "~",
				"empty":       "",
				"date":        "2001-12-14",
				"multi":       "line1\nline2\n",
				"spaces":      "  padded  ",
				"colon":       "a: b",
				"hash":        "# not a comment",
				"unicode":     "héllo ✓ \u202e",
				"json-object": `{"a":1}`,
				"nested":      map[string]interface{}{"a": map[string]interface{}{"b": json.Number("1")}, "list": []interface{}{"x", json.Number("2"), nil, true}},
			}},
		},
		Skipped: []Skipped{{Path: "app/gone", Reason: "latest version is deleted"}},
	}
}

func TestRoundTripIsExact(t *testing.T) {
	for _, format := range []string{"yaml", "json"} {
		t.Run(format, func(t *testing.T) {
			want := tricky()
			out, err := Marshal(want, format)
			if err != nil {
				t.Fatal(err)
			}
			got, err := Unmarshal(out)
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("round trip changed the data\nwant %#v\ngot  %#v\nfile:\n%s", want, got, out)
			}
		})
	}
}

func TestYAMLLayout(t *testing.T) {
	out, err := Marshal(&Document{Secrets: []Secret{{Path: "app/db", Data: map[string]interface{}{"port": json.Number("5432"), "user": "u"}}}}, "yaml")
	if err != nil {
		t.Fatal(err)
	}
	want := "medusa_export: 2\nroot: \"\"\nsecrets:\n  - path: app/db\n    data:\n      port: 5432\n      user: u\n"
	if y := mustYAML(t, map[string]interface{}{"a": "on", "b": "No"}); !strings.Contains(y, `a: "on"`) || !strings.Contains(y, `b: "No"`) {
		t.Fatalf("YAML 1.1 boolean words must be quoted:\n%s", y)
	}
	if string(out) != want {
		t.Fatalf("got:\n%s\nwant:\n%s", out, want)
	}
}

func TestNotVersioned(t *testing.T) {
	for name, data := range map[string]string{
		"legacy yaml": "A:\n  B:\n    k: v\n",
		"legacy json": `{"A":{"B":{"k":"v"}}}`,
		"list":        "- a\n- b\n",
		"invalid":     "a: [unclosed\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Unmarshal([]byte(data)); !errors.Is(err, ErrNotVersioned) {
				t.Fatalf("expected ErrNotVersioned, got %v", err)
			}
		})
	}
}

func TestStrictReading(t *testing.T) {
	cases := map[string]struct{ data, want string }{
		"newer version":           {"medusa_export: 3\nsecrets: []\n", "newer than this Medusa supports"},
		"version as string":       {"medusa_export: \"2\"\nsecrets: []\n", "must be a number"},
		"unknown top field":       {"medusa_export: 2\nsecrets: []\nextra: 1\n", `unknown top-level field "extra"`},
		"unknown secret field":    {"medusa_export: 2\nsecrets:\n  - path: a\n    data: {}\n    versions: {}\n", `unknown field "versions"`},
		"unknown metadata field":  {"medusa_export: 2\nsecrets:\n  - path: a\n    data: {}\n    metadata:\n      owner: x\n", `unknown metadata field "owner"`},
		"metadata not a map":      {"medusa_export: 2\nsecrets:\n  - path: a\n    data: {}\n    metadata: [1]\n", `"metadata" must be a map`},
		"negative max_versions":   {"medusa_export: 2\nsecrets:\n  - path: a\n    data: {}\n    metadata:\n      max_versions: -1\n", `"max_versions" must be a whole number`},
		"fractional max_versions": {"medusa_export: 2\nsecrets:\n  - path: a\n    data: {}\n    metadata:\n      max_versions: 1.5\n", `"max_versions" must be a whole number`},
		"string cas_required":     {"medusa_export: 2\nsecrets:\n  - path: a\n    data: {}\n    metadata:\n      cas_required: \"yes\"\n", `"cas_required" must be true or false`},
		"bad duration":            {"medusa_export: 2\nsecrets:\n  - path: a\n    data: {}\n    metadata:\n      delete_version_after: soon\n", `"delete_version_after" must be a duration`},
		"negative duration":       {"medusa_export: 2\nsecrets:\n  - path: a\n    data: {}\n    metadata:\n      delete_version_after: -1h\n", `"delete_version_after" must be a duration`},
		"non-string custom":       {"medusa_export: 2\nsecrets:\n  - path: a\n    data: {}\n    metadata:\n      custom_metadata:\n        a: 1\n", `"custom_metadata" must be a map of strings`},
		"missing secrets":         {"medusa_export: 2\n", `"secrets" must be a list`},
		"missing data":            {"medusa_export: 2\nsecrets:\n  - path: a\n", `"data" must be a map`},
		"data not a map":          {"medusa_export: 2\nsecrets:\n  - path: a\n    data: x\n", `"data" must be a map`},
		"empty path":              {"medusa_export: 2\nsecrets:\n  - path: \"\"\n    data: {}\n", "non-empty string"},
		"duplicate path":          {"medusa_export: 2\nsecrets:\n  - path: a\n    data: {}\n  - path: /a/\n    data: {}\n", "appears more than once"},
		"duplicate yaml key":      {"medusa_export: 2\nsecrets:\n  - path: a\n    data:\n      k: 1\n      k: 2\n", "appears more than once"},
		"duplicate json key":      {`{"medusa_export":2,"secrets":[{"path":"a","data":{"k":"x","k":"y"}}]}`, "appears more than once"},
		"yaml alias":              {"medusa_export: 2\nsecrets:\n  - path: a\n    data: &d {k: v}\n  - path: b\n    data: *d\n", "aliases are not allowed"},
		"yaml merge key":          {"medusa_export: 2\nsecrets:\n  - path: a\n    data:\n      <<: {k: v}\n", "keys must be plain strings"},
		"infinity":                {"medusa_export: 2\nsecrets:\n  - path: a\n    data:\n      f: .inf\n", "not representable in JSON"},
		"binary":                  {"medusa_export: 2\nsecrets:\n  - path: a\n    data:\n      b: !!binary aGk=\n", "unsupported YAML tag"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Unmarshal([]byte(c.data))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("expected an error containing %q, got %v", c.want, err)
			}
		})
	}
}

func TestErrorsDoNotQuoteValues(t *testing.T) {
	const secret = "hunter2-secret"
	for name, data := range map[string]string{
		"yaml bad bool": "medusa_export: 2\nsecrets:\n  - path: a\n    data:\n      b: !!bool " + secret + "\n",
		"yaml bad int":  "medusa_export: 2\nsecrets:\n  - path: a\n    data:\n      i: !!int " + secret + "\n",
		"json broken":   `{"medusa_export":2,"secrets":[{"path":"a","data":{"k":"` + secret + `"}}]`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Unmarshal([]byte(data))
			if err == nil {
				t.Fatal("expected an error")
			}
			if strings.Contains(err.Error(), secret) {
				t.Fatalf("error quotes a value: %v", err)
			}
		})
	}
}

func TestOtherYAMLNumberFormsAreExact(t *testing.T) {
	d, err := Unmarshal([]byte("medusa_export: 2\nsecrets:\n  - path: a\n    data:\n      hex: 0x1F\n      big: 123456789012345678901234567890\n      plus: +5\n      flt: 1.\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]interface{}{"hex": json.Number("31"), "big": json.Number("123456789012345678901234567890"), "plus": json.Number("5"), "flt": json.Number("1")}
	if !reflect.DeepEqual(d.Secrets[0].Data, want) {
		t.Fatalf("got %#v", d.Secrets[0].Data)
	}
}

func TestEmptyExport(t *testing.T) {
	for _, format := range []string{"yaml", "json"} {
		out, err := Marshal(&Document{}, format)
		if err != nil {
			t.Fatal(err)
		}
		d, err := Unmarshal(out)
		if err != nil || len(d.Secrets) != 0 {
			t.Fatalf("%s: %v %+v\n%s", format, err, d, out)
		}
	}
}

// mustYAML marshals one secret with data and returns the file.
func mustYAML(t *testing.T, data map[string]interface{}) string {
	t.Helper()
	out, err := Marshal(&Document{Secrets: []Secret{{Path: "p", Data: data}}}, "yaml")
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

func TestRoot(t *testing.T) {
	d, err := Unmarshal([]byte("medusa_export: 2\nroot: /app/db/\nsecrets: []\n"))
	if err != nil || !d.HasRoot || d.Root != "app/db" {
		t.Fatalf("root: %+v %v", d, err)
	}
	d, err = Unmarshal([]byte("medusa_export: 2\nsecrets: []\n"))
	if err != nil || d.HasRoot {
		t.Fatalf("a file without root must say so: %+v %v", d, err)
	}
	if _, err := Unmarshal([]byte("medusa_export: 2\nroot: [a]\nsecrets: []\n")); err == nil || !strings.Contains(err.Error(), `"root" must be a string`) {
		t.Fatalf("expected a root type error, got %v", err)
	}
}
