package vaultengine

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jonasvinther/medusa/pkg/exportfile"
)

// metadataServer serves secret "s" with metadata, "plain" with default
// metadata, and "hidden" whose metadata the token may not read. It records
// the body of every write.
func metadataServer(t *testing.T) (*Client, func() map[string]string) {
	t.Helper()
	var mu sync.Mutex
	writes := map[string]string{}
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPut || r.Method == http.MethodPost {
			body, _ := io.ReadAll(r.Body)
			mu.Lock()
			writes[r.URL.Path] = string(body)
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.URL.Query().Get("list") == "true" {
			// No folders: each name is a secret.
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte(`{"errors":[]}`))
			return
		}
		switch r.URL.Path {
		case "/v1/secret/data/s", "/v1/secret/data/plain", "/v1/secret/data/hidden":
			w.Write([]byte(`{"data":{"data":{"k":"v"},"metadata":{"deletion_time":"","destroyed":false}}}`))
		case "/v1/secret/metadata/s":
			w.Write([]byte(`{"data":{"current_version":4,"max_versions":5,"cas_required":true,"delete_version_after":"720h0m0s","custom_metadata":{"owner":"payments"},"versions":{}}}`))
		case "/v1/secret/metadata/plain":
			w.Write([]byte(`{"data":{"current_version":1,"max_versions":0,"cas_required":false,"delete_version_after":"0s","custom_metadata":null}}`))
		default:
			w.WriteHeader(http.StatusForbidden)
			w.Write([]byte(`{"errors":["permission denied"]}`))
		}
	})
	return client, func() map[string]string {
		mu.Lock()
		defer mu.Unlock()
		return writes
	}
}

func TestExportReadsMetadata(t *testing.T) {
	client, _ := metadataServer(t)
	doc, err := client.Export("s")
	if err != nil {
		t.Fatal(err)
	}
	want := &exportfile.Metadata{MaxVersions: 5, CASRequired: true, DeleteVersionAfter: 720 * time.Hour, CustomMetadata: map[string]string{"owner": "payments"}}
	if !reflect.DeepEqual(doc.Secrets[0].Metadata, want) {
		t.Fatalf("got %+v", doc.Secrets[0].Metadata)
	}

	doc, err = client.Export("plain")
	if err != nil || doc.Secrets[0].Metadata != nil {
		t.Fatalf("default metadata must be nil, got %+v, %v", doc, err)
	}
}

func TestExportFailsWhenMetadataIsUnreadable(t *testing.T) {
	// Leaving the metadata out would lose it without a word.
	client, _ := metadataServer(t)
	_, err := client.Export("hidden")
	var readErrs ReadErrors
	if !errors.As(err, &readErrs) || readErrs[0].Path != "secret/hidden (metadata)" {
		t.Fatalf("expected the metadata to be reported unreadable, got %v", err)
	}
}

func TestWriteMetadata(t *testing.T) {
	client, writes := metadataServer(t)
	md := &exportfile.Metadata{MaxVersions: 5, DeleteVersionAfter: 90 * time.Minute, CustomMetadata: map[string]string{"owner": "payments"}}
	if err := client.WriteMetadata("s", md); err != nil {
		t.Fatal(err)
	}
	if err := client.WriteMetadata("plain", nil); err != nil {
		t.Fatal(err)
	}
	got := map[string]map[string]interface{}{}
	for p, body := range writes() {
		var m map[string]interface{}
		if err := json.Unmarshal([]byte(body), &m); err != nil {
			t.Fatal(err)
		}
		got[p] = m
	}
	want := map[string]map[string]interface{}{
		"/v1/secret/metadata/s": {"max_versions": 5.0, "cas_required": false, "delete_version_after": "1h30m0s", "custom_metadata": map[string]interface{}{"owner": "payments"}},
		// nil resets every field, and removes all custom metadata.
		"/v1/secret/metadata/plain": {"max_versions": 0.0, "cas_required": false, "delete_version_after": "0s", "custom_metadata": map[string]interface{}{}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}
}

func TestWriteMetadataErrors(t *testing.T) {
	client, _ := metadataServer(t)
	client.SetEngineType("kv1")
	err := client.WriteMetadata("s", &exportfile.Metadata{MaxVersions: 1})
	if !errors.Is(err, ErrNoMetadataInKV1) {
		t.Fatalf("expected ErrNoMetadataInKV1, got %v", err)
	}
	if md, err := client.ReadMetadata("s"); md != nil || err != nil {
		t.Fatalf("KV v1 has no metadata, got %+v, %v", md, err)
	}

	client.SetEngineType("kv2")
	if err := client.WriteMetadata("../x", nil); err == nil || !strings.Contains(err.Error(), "..") {
		t.Fatalf("expected the path to be refused, got %v", err)
	}
}

func TestOverwriteSecretThatRequiresCAS(t *testing.T) {
	var mu sync.Mutex
	var bodies []string
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && r.URL.Path == "/v1/secret/metadata/s" {
			w.Write([]byte(`{"data":{"current_version":7,"cas_required":true}}`))
			return
		}
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, string(body))
		mu.Unlock()
		if !strings.Contains(string(body), `"cas":7`) {
			w.WriteHeader(http.StatusBadRequest)
			w.Write([]byte(`{"errors":["check-and-set parameter required for this call"]}`))
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	if err := client.WriteSecret("s", map[string]interface{}{"k": "v"}); err != nil {
		t.Fatal(err)
	}
	if len(bodies) != 2 || bodies[1] != `{"data":{"k":"v"},"options":{"cas":7}}` {
		t.Fatalf("unexpected writes: %v", bodies)
	}

	// Create-only writes never retry: cas 0 already says "only if new".
	bodies = nil
	if err := client.CreateSecret("s", map[string]interface{}{"k": "v"}); err == nil || len(bodies) != 1 {
		t.Fatalf("create-only retried or succeeded: %v, %v", err, bodies)
	}
}
