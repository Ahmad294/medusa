package vaultengine

import (
	"net/http"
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

func TestSecretReadUnexpectedFormatReturnsError(t *testing.T) {
	const secretValue = "s3cr3t-hunter2-value"

	// "data" is a plain string instead of a key/value map, and the version
	// is not deleted. This used to be dropped from the export silently.
	client := newTestClient(t, kv2Response(http.StatusOK,
		`{"data":{"data":"`+secretValue+`","metadata":{"deletion_time":"","destroyed":false}}}`))

	data, err := client.SecretRead("app/db")
	if err == nil || !strings.Contains(err.Error(), "unexpected data format") {
		t.Fatalf("expected an unexpected-format error, got data %v, err %v", data, err)
	}
	if strings.Contains(err.Error(), secretValue) {
		t.Fatalf("secret value leaked into the error: %v", err)
	}
}

func TestSecretReadDeletedOrDestroyedVersionHasNoData(t *testing.T) {
	cases := map[string]string{
		"soft deleted": `{"data":{"data":null,"metadata":{"deletion_time":"2026-01-01T00:00:00Z","destroyed":false}}}`,
		"destroyed":    `{"data":{"data":null,"metadata":{"deletion_time":"","destroyed":true}}}`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			// Vault answers 404 for a deleted version, with the metadata.
			client := newTestClient(t, kv2Response(http.StatusNotFound, body))
			data, err := client.SecretRead("app/db")
			if err != nil || data != nil {
				t.Fatalf("expected no data and no error, got %v, %v", data, err)
			}
		})
	}
}

func TestSecretReadReturnsVaultErrors(t *testing.T) {
	client := newTestClient(t, kv2Response(http.StatusForbidden, `{"errors":["1 error occurred:\n\t* permission denied\n\n"]}`))

	if _, err := client.SecretRead("app/db"); err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("expected a permission error instead of exiting, got %v", err)
	}
}

func TestSecretReadMissingSecretReturnsError(t *testing.T) {
	client := newTestClient(t, kv2Response(http.StatusNotFound, `{"errors":[]}`))

	if _, err := client.SecretRead("app/db"); err == nil {
		t.Fatal("expected an error for a listed secret that cannot be found")
	}
}
