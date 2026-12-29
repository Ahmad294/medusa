package verify

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jonasvinther/medusa/pkg/exportfile"
)

func TestEqual(t *testing.T) {
	cases := []struct {
		a, b interface{}
		want bool
	}{
		{json.Number("1"), json.Number("1.0"), true},
		{json.Number("1e3"), json.Number("1000"), true},
		{json.Number("12345678901234567890"), json.Number("12345678901234567000"), false},
		{json.Number("12345678901234567890"), json.Number("12345678901234567890"), true},
		{5432, json.Number("5432"), true},
		{1.5, json.Number("1.5"), true},
		{json.Number("1"), "1", false},
		{"1", json.Number("1"), false},
		{nil, "", false},
		{nil, nil, true},
		{true, "true", false},
		{map[string]interface{}{"a": json.Number("1")}, map[string]interface{}{"a": 1}, true},
		{map[string]interface{}{"a": 1}, map[string]interface{}{"a": 1, "b": 2}, false},
		{[]interface{}{"x", json.Number("2")}, []interface{}{"x", 2}, true},
		{[]interface{}{"x"}, []interface{}{"x", "y"}, false},
		{map[string]interface{}{}, []interface{}{}, false},
	}
	for _, c := range cases {
		if got := Equal(c.a, c.b); got != c.want {
			t.Errorf("Equal(%#v, %#v) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}

func TestHugeExponentDoesNotExhaustMemory(t *testing.T) {
	start := time.Now()
	if Equal(json.Number("1e999999999"), json.Number("1e999999998")) {
		t.Fatal("different numbers compared equal")
	}
	if !Equal(json.Number("1e999999999"), json.Number("1e999999999")) {
		t.Fatal("identical text compared unequal")
	}
	if time.Since(start) > time.Second {
		t.Fatal("comparison too slow")
	}
}

func TestCompare(t *testing.T) {
	const secret = "hunter2"
	r := Compare(Input{
		Want: map[string]map[string]interface{}{
			"app/same":    {"k": "v", "n": json.Number("1")},
			"app/changed": {"password": secret, "user": "u"},
			"app/missing": {"k": "v"},
			"app/deleted": {"k": "v"},
		},
		WantAbsent: map[string]string{"app/gone": "latest version is deleted"},
		Got: map[string]map[string]interface{}{
			"app/same":    {"k": "v", "n": json.Number("1.0")},
			"app/changed": {"password": "other", "user": "u", "added": "x"},
			"app/gone":    {"k": "back"},
			"app/new":     {"k": "v"},
		},
		GotSkipped: map[string]string{"app/deleted": "latest version is deleted"},
		CheckExtra: true,
	})
	want := []Problem{
		{"app/changed", Different, "keys: added, password"},
		{"app/deleted", Missing, "latest version is deleted on the server"},
		{"app/gone", Extra, "left out by the export (latest version is deleted) but present on the server"},
		{"app/missing", Missing, ""},
		{"app/new", Extra, ""},
	}
	if !reflect.DeepEqual(r.Problems, want) {
		t.Fatalf("problems:\n got %+v\nwant %+v", r.Problems, want)
	}
	if r.Checked != 4 || r.Matched != 1 {
		t.Fatalf("counts: %+v", r)
	}
	if s := r.Summary(); s != "4 secret(s) checked: 1 matched, 2 missing, 1 different, 2 extra" {
		t.Fatalf("summary: %s", s)
	}
	for _, p := range r.Problems {
		if strings.Contains(p.Path+p.Detail, secret) || strings.Contains(p.Detail, "other") {
			t.Fatalf("a value leaked into the report: %+v", p)
		}
	}
}

func TestCompareWithoutExtraCheck(t *testing.T) {
	r := Compare(Input{
		Want: map[string]map[string]interface{}{"a": {"k": "v"}},
		Got:  map[string]map[string]interface{}{"a": {"k": "v"}, "b": {"k": "v"}},
	})
	if len(r.Problems) != 0 || r.Matched != 1 {
		t.Fatalf("extras must not be reported without CheckExtra: %+v", r)
	}
}

// Beyond maxExponent numbers are compared as text, not by value.
func TestHugeExponentsAreComparedAsText(t *testing.T) {
	if !Equal(json.Number("1e5000"), json.Number("1e5000")) {
		t.Fatal("same text must be equal")
	}
	if Equal(json.Number("1e5000"), json.Number("10e4999")) {
		t.Fatal("numbers beyond the exponent limit must be compared as text")
	}
	if !Equal(json.Number("1e3"), json.Number("1000")) {
		t.Fatal("small exponents must still be compared by value")
	}
}

func TestCompareMetadata(t *testing.T) {
	data := map[string]interface{}{"k": "v"}
	in := Input{
		Want: map[string]map[string]interface{}{"a": data, "b": data, "c": data, "d": data},
		Got: map[string]map[string]interface{}{
			"a": data, "b": data, "c": data, "d": {"k": "other"},
		},
		WantMeta: map[string]*exportfile.Metadata{
			"a": {MaxVersions: 5, CustomMetadata: map[string]string{"owner": "payments"}},
			"b": {MaxVersions: 5},
			"d": {CASRequired: true},
		},
		GotMeta: map[string]*exportfile.Metadata{
			"a": {MaxVersions: 5, CustomMetadata: map[string]string{"owner": "payments"}},
			"c": {CustomMetadata: map[string]string{"owner": "someone-else"}},
		},
		CheckMeta: true,
	}
	want := []Problem{
		{"b", Different, "metadata: max_versions"},
		{"c", Different, "metadata: custom_metadata"},
		{"d", Different, "keys: k; metadata: cas_required"},
	}
	if r := Compare(in); !reflect.DeepEqual(r.Problems, want) || r.Matched != 1 {
		t.Fatalf("got %+v", r)
	}

	// Legacy files: metadata is not compared.
	in.CheckMeta = false
	if r := Compare(in); len(r.Problems) != 1 || r.Problems[0].Detail != "keys: k" {
		t.Fatalf("got %+v", r.Problems)
	}
}
