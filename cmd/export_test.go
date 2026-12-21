package cmd

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/jonasvinther/medusa/pkg/vaultengine"
)

func TestRemoveValuesMasksEveryValue(t *testing.T) {
	data := vaultengine.Folder{
		"app": vaultengine.Folder{
			"db": map[string]interface{}{
				"port":     json.Number("5432"),
				"enabled":  true,
				"ratio":    1.5,
				"password": "hunter2",
				"nothing":  nil,
			},
		},
		"top": "s3cret",
	}

	removeValues(data)

	out, err := vaultengine.ConvertToJSON(data)
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"5432", "true", "1.5", "hunter2", "s3cret", "null"} {
		if strings.Contains(string(out), leak) {
			t.Fatalf("value %q visible in keys-only output: %s", leak, out)
		}
	}
	for _, key := range []string{"app", "db", "port", "password", "top"} {
		if !strings.Contains(string(out), key) {
			t.Fatalf("key %q missing from keys-only output: %s", key, out)
		}
	}
}
