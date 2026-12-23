package vaultengine

import (
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

// kv2Response returns a handler that answers every request with body.
func kv2Response(status int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		w.Write([]byte(body))
	}
}

func TestReadSecretUnexpectedFormatReturnsError(t *testing.T) {
	const secretValue = "s3cr3t-hunter2-value"

	// "data" is a plain string instead of a key/value map, and the version
	// is not deleted. This used to be dropped from the export silently.
	client := newTestClient(t, kv2Response(http.StatusOK,
		`{"data":{"data":"`+secretValue+`","metadata":{"deletion_time":"","destroyed":false}}}`))

	data, _, err := client.ReadSecret("app/db")
	if err == nil || !strings.Contains(err.Error(), "unexpected data format") {
		t.Fatalf("expected an unexpected-format error, got data %v, err %v", data, err)
	}
	if strings.Contains(err.Error(), secretValue) {
		t.Fatalf("secret value leaked into the error: %v", err)
	}
}

func TestReadSecretDeletedOrDestroyedVersionHasNoData(t *testing.T) {
	cases := map[string]struct{ body, reason string }{
		"soft deleted": {`{"data":{"data":null,"metadata":{"deletion_time":"2026-01-01T00:00:00Z","destroyed":false}}}`, SkipDeleted},
		"destroyed":    {`{"data":{"data":null,"metadata":{"deletion_time":"","destroyed":true}}}`, SkipDestroyed},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			// Vault answers 404 for a deleted version, with the metadata.
			client := newTestClient(t, kv2Response(http.StatusNotFound, c.body))
			data, skip, err := client.ReadSecret("app/db")
			if err != nil || data != nil || skip != c.reason {
				t.Fatalf("expected no data and skip %q, got %v, %q, %v", c.reason, data, skip, err)
			}
		})
	}
}

func TestReadSecretReturnsVaultErrors(t *testing.T) {
	client := newTestClient(t, kv2Response(http.StatusForbidden, `{"errors":["1 error occurred:\n\t* permission denied\n\n"]}`))

	if _, _, err := client.ReadSecret("app/db"); err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("expected a permission error instead of exiting, got %v", err)
	}
}

func TestReadSecretMissingSecretReturnsError(t *testing.T) {
	client := newTestClient(t, kv2Response(http.StatusNotFound, `{"errors":[]}`))

	if _, _, err := client.ReadSecret("app/db"); err == nil {
		t.Fatal("expected an error for a listed secret that cannot be found")
	}
}

func TestReadSecretKeepsDataExactly(t *testing.T) {
	// Nested values used to be folded into a "json-object" string.
	client := newTestClient(t, kv2Response(http.StatusOK,
		`{"data":{"data":{"big":12345678901234567890,"n":null,"nested":{"a":[1,"x"]},"json-object":"literal"},"metadata":{"deletion_time":"","destroyed":false}}}`))

	data, skip, err := client.ReadSecret("app/db")
	if err != nil || skip != "" {
		t.Fatal(err, skip)
	}
	want := map[string]interface{}{
		"big":         json.Number("12345678901234567890"),
		"n":           nil,
		"nested":      map[string]interface{}{"a": []interface{}{json.Number("1"), "x"}},
		"json-object": "literal",
	}
	if !reflect.DeepEqual(data, want) {
		t.Fatalf("got %#v", data)
	}
}

func TestReadSecretEmpty(t *testing.T) {
	client := newTestClient(t, kv2Response(http.StatusOK, `{"data":{"data":{},"metadata":{"deletion_time":"","destroyed":false}}}`))
	data, skip, err := client.ReadSecret("app/db")
	if err != nil || skip != "" || data == nil || len(data) != 0 {
		t.Fatalf("an empty secret must be an empty map, got %#v %q %v", data, skip, err)
	}
}
