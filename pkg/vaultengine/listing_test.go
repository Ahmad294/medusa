package vaultengine

import (
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"
)

// newListingClient returns a client whose fake Vault server lists "a/" at
// the mount root, lists keys under "a/", and serves every secret. It records
// every request path.
func newListingClient(t *testing.T, keys []string) (*Client, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var paths []string
	listing, err := json.Marshal(map[string]interface{}{"data": map[string]interface{}{"keys": keys}})
	if err != nil {
		t.Fatal(err)
	}
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Query().Get("list") == "true" && r.URL.Path == "/v1/secret/metadata":
			w.Write([]byte(`{"data":{"keys":["a/"]}}`))
		case r.URL.Query().Get("list") == "true" && r.URL.Path == "/v1/secret/metadata/a":
			w.Write(listing)
		case strings.HasPrefix(r.URL.Path, "/v1/secret/data/"):
			w.Write([]byte(`{"data":{"data":{"k":"v"},"metadata":{"deleted_time":"","destroyed":false}}}`))
		default:
			w.Write([]byte(`{"data":{"keys":[]}}`))
		}
	})
	return client, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), paths...)
	}
}

// maliciousKeys are LIST entries that a real Vault never returns but a
// malicious server could, to steer the next request outside the mount.
var maliciousKeys = map[string]string{
	"dot-dot folder":       "../",
	"dot-dot secret":       "..",
	"deep dot-dot":         "x/../../../sys/",
	"dot":                  "./",
	"empty":                "",
	"slash only":           "/",
	"control character":    "a\x00b",
	"invisible formatting": "a\u202eb",
}

// insideMount reports whether a request path stays in the secret mount's
// KV v2 API.
func insideMount(p string) bool {
	return p == "/v1/secret/metadata" || strings.HasPrefix(p, "/v1/secret/metadata/") || strings.HasPrefix(p, "/v1/secret/data/")
}

func TestExportRefusesMaliciousListedKeys(t *testing.T) {
	for name, key := range maliciousKeys {
		t.Run(name, func(t *testing.T) {
			client, requests := newListingClient(t, []string{"ok", key})

			if _, err := client.Export(""); err == nil || !strings.Contains(err.Error(), "refusing key") {
				t.Fatalf("expected export to refuse the listed key %q, got %v", key, err)
			}
			for _, p := range requests() {
				if !insideMount(p) {
					t.Fatalf("export sent a request outside the mount: %s (all: %v)", p, requests())
				}
			}
		})
	}
}

func TestCollectPathsRefusesMaliciousListedKeys(t *testing.T) {
	for name, key := range maliciousKeys {
		t.Run(name, func(t *testing.T) {
			client, requests := newListingClient(t, []string{"ok", key})

			if _, err := client.CollectPaths(""); err == nil || !strings.Contains(err.Error(), "refusing key") {
				t.Fatalf("expected CollectPaths to refuse the listed key %q, got %v", key, err)
			}
			for _, p := range requests() {
				if !insideMount(p) {
					t.Fatalf("request outside the mount: %s", p)
				}
			}
		})
	}
}

func TestExportFollowsNormalListedKeys(t *testing.T) {
	client, _ := newListingClient(t, []string{"db", "nested/"})

	doc, err := client.Export("")
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Secrets) != 1 || doc.Secrets[0].Path != "a/db" || doc.Secrets[0].Data["k"] != "v" {
		t.Fatalf("unexpected export: %+v", doc)
	}
	paths, err := client.CollectPaths("")
	if err != nil {
		t.Fatal(err)
	}
	// CollectPaths returns paths with a leading slash (CleanupPath).
	if len(paths) != 1 || paths[0] != "/a/db" {
		t.Fatalf("unexpected paths: %v", paths)
	}
}
