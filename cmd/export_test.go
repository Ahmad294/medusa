package cmd

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/jonasvinther/medusa/pkg/exportfile"
)

func TestMaskValuesMasksEveryValue(t *testing.T) {
	doc := &exportfile.Document{Secrets: []exportfile.Secret{
		{Path: "app/db", Data: map[string]interface{}{
			"port":     json.Number("5432"),
			"enabled":  true,
			"ratio":    1.5,
			"password": "hunter2",
			"nothing":  nil,
			"list":     []interface{}{"in-list"},
			"nested":   map[string]interface{}{"inner": "s3cret"},
		}},
	}}

	maskValues(doc)

	out, err := exportfile.Marshal(doc, "json")
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"5432", "true", "1.5", "hunter2", "s3cret", "null", "in-list"} {
		if strings.Contains(string(out), leak) {
			t.Fatalf("value %q visible in keys-only output: %s", leak, out)
		}
	}
	for _, key := range []string{"app/db", "port", "password", "nested", "inner", "list"} {
		if !strings.Contains(string(out), key) {
			t.Fatalf("key %q missing from keys-only output: %s", key, out)
		}
	}
}
