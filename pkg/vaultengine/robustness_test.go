package vaultengine

import (
	"net/http"
	"strings"
	"testing"
)

// Unexpected server answers must give an error, never a panic.
func TestUnexpectedServerDataIsAnError(t *testing.T) {
	cases := []struct {
		name, body, want string
		call             func(*Client) error
	}{
		{"LIST without a key list", `{"data":{"keys":"x"}}`, "no list of keys", func(c *Client) error {
			_, err := c.FolderRead("app")
			return err
		}},
		{"mount path not a string", `{"data":{"path":5,"type":"kv","options":{"version":"2"}}}`, "unable to find the mount", func(c *Client) error {
			_, _, err := c.LookupMount("secret/app")
			return err
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.Write([]byte(tc.body))
			})
			if err := tc.call(client); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected an error containing %q, got %v", tc.want, err)
			}
		})
	}
}

func TestListedSecretWithoutReadableVersion(t *testing.T) {
	// A metadata-only key, or one removed during the export: listed, but
	// a read finds nothing.
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte(`{"errors":[]}`))
	})
	_, _, err := client.ReadSecret("app/onlymeta")
	if err == nil || err.Error() != "listed but has no readable version (metadata only, or removed during the export)" {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestDeleteErrorIsCompact(t *testing.T) {
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		w.Write([]byte(`{"errors":["1 error occurred:\n\t* permission denied\n\n"]}`))
	})
	_, err := client.SecretDelete("/del/b")
	if err == nil || err.Error() != "secret/del/b: HTTP 403: permission denied" {
		t.Fatalf("unexpected error: %v", err)
	}
}
