package vaultengine

import (
	"bytes"
	"log"
	"net/http"
	"os"
	"strings"
	"testing"
)

func TestSecretReadUnexpectedFormatDoesNotLogSecret(t *testing.T) {
	const secretValue = "s3cr3t-hunter2-value"

	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// "data" is a plain string instead of a key/value map.
		w.Write([]byte(`{"data":{"data":"` + secretValue + `","metadata":{"deleted":"","destroyed":false}}}`))
	})

	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	client.SecretRead("app/db")

	out := buf.String()
	if !strings.Contains(out, "unexpected data format") {
		t.Fatalf("expected an error to be logged, got %q", out)
	}
	if strings.Contains(out, secretValue) {
		t.Fatalf("secret value leaked into the log: %q", out)
	}
}
