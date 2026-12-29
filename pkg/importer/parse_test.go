package importer

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestParseVersionedFile(t *testing.T) {
	plan, err := Parse([]byte("medusa_export: 2\nsecrets:\n  - path: app/db\n    data:\n      big: 12345678901234567890\n      n: null\n      json-object: literal\n  - path: app/empty\n    data: {}\nskipped:\n  - path: app/old\n    reason: latest version is deleted\n"))
	if err != nil {
		t.Fatal(err)
	}
	if plan.Legacy {
		t.Fatal("a versioned file was read as legacy")
	}
	want := map[string]map[string]interface{}{
		"app/db":    {"big": json.Number("12345678901234567890"), "n": nil, "json-object": "literal"},
		"app/empty": {},
	}
	if !reflect.DeepEqual(plan.Secrets, want) {
		t.Fatalf("got %#v", plan.Secrets)
	}
	if len(plan.Skipped) != 1 || plan.Skipped[0].Path != "app/old" {
		t.Fatalf("skipped: %+v", plan.Skipped)
	}
}

func TestParseLegacyFile(t *testing.T) {
	for _, data := range []string{"A:\n  B:\n    k: v\n", `{"A":{"B":{"k":"v"}}}`} {
		plan, err := Parse([]byte(data))
		if err != nil {
			t.Fatal(err)
		}
		if !plan.Legacy || plan.Secrets["/A/B"]["k"] != "v" {
			t.Fatalf("legacy file misread: %+v", plan)
		}
	}
}

func TestParseRefusesBrokenVersionedFile(t *testing.T) {
	// Valid for the legacy parser, invalid as a versioned file: it must not
	// be imported as a nested legacy file.
	for _, data := range []string{
		"medusa_export: 2\nsecrets: not-a-list\n",
		"medusa_export: 2\nsecrets:\n  - path: a\n    data: {}\n    extra: 1\n",
	} {
		if _, err := Parse([]byte(data)); err == nil || !strings.Contains(err.Error(), "invalid export file") {
			t.Fatalf("expected an invalid export file error, got %v", err)
		}
	}
}

func TestLegacyImportRefusesVersionedData(t *testing.T) {
	_, err := Import([]byte("medusa_export: 2\nsecrets: broken\n"))
	if err == nil || !strings.Contains(err.Error(), "has a format version but is not valid") {
		t.Fatalf("expected a refusal, got %v", err)
	}
}
