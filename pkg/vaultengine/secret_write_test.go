package vaultengine

import (
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
)

type recordedRequest struct {
	method, path, body string
}

// newRecordingClient returns a client whose fake Vault server records every
// request it receives.
func newRecordingClient(t *testing.T, engineType string) (*Client, func() []recordedRequest) {
	t.Helper()
	var mu sync.Mutex
	var requests []recordedRequest
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		requests = append(requests, recordedRequest{r.Method, r.URL.Path, string(body)})
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
	client.SetEngineType(engineType)
	return client, func() []recordedRequest {
		mu.Lock()
		defer mu.Unlock()
		return append([]recordedRequest(nil), requests...)
	}
}

func TestValidateSecretPath(t *testing.T) {
	valid := []string{"", "/", "app", "app/db", "/app/db/", "a.b/c..d", "ünïcode/päth", "with space/x"}
	invalid := []string{
		"..", "app/..", "app/../../sys/policy/evil", "./app", "app/./db",
		"app//db", "app/\x00db", "app/db\n", "../",
		// Invisible formatting characters (Unicode category Cf).
		"app/\u202edb", "app/d\u200bb", "\ufeffapp", "app/\u2066x\u2069", "app/\u00adx",
	}
	for _, p := range valid {
		if err := ValidateSecretPath(p); err != nil {
			t.Errorf("%q rejected: %v", p, err)
		}
	}
	for _, p := range invalid {
		if err := ValidateSecretPath(p); err == nil {
			t.Errorf("%q accepted", p)
		}
	}
}

func TestSecretWriteRefusesPathTraversal(t *testing.T) {
	client, requests := newRecordingClient(t, "kv1")

	client.SecretWrite("app/../../sys/policy/evil", map[string]interface{}{"policy": "path \"*\" {}"})

	if got := requests(); len(got) != 0 {
		t.Fatalf("traversal path reached Vault: %+v", got)
	}
}

func TestSecretWriteJSONObjectCannotInjectFields(t *testing.T) {
	client, requests := newRecordingClient(t, "kv2")

	// Previously pasted verbatim into {"data":%s}, producing an extra
	// top-level "options" field in the request.
	client.SecretWrite("app/db", map[string]interface{}{
		"json-object": `{"a":1},"options":{"cas":0}`,
	})

	if got := requests(); len(got) != 0 {
		t.Fatalf("injected request reached Vault: %+v", got)
	}
}

func TestSecretWriteJSONObject(t *testing.T) {
	client, requests := newRecordingClient(t, "kv2")

	client.SecretWrite("app/db", map[string]interface{}{
		"json-object": `{"big":12345678901234567890,"list":[1,2],"nested":{"k":"v"}}`,
	})

	got := requests()
	if len(got) != 1 {
		t.Fatalf("expected one request, got %+v", got)
	}
	if got[0].path != "/v1/secret/data/app/db" {
		t.Fatalf("unexpected path %s", got[0].path)
	}
	for _, want := range []string{`"data":{`, `12345678901234567890`, `"list":[1,2]`, `"nested":{"k":"v"}`} {
		if !strings.Contains(got[0].body, want) {
			t.Fatalf("body %s does not contain %s", got[0].body, want)
		}
	}
	if strings.Contains(got[0].body, "options") {
		t.Fatal("unexpected options field")
	}
}

func TestSecretWriteJSONObjectNonStringDoesNotPanic(t *testing.T) {
	client, requests := newRecordingClient(t, "kv1")

	client.SecretWrite("app/db", map[string]interface{}{"json-object": 42})

	if got := requests(); len(got) != 0 {
		t.Fatalf("invalid json-object reached Vault: %+v", got)
	}
}

func TestSecretDeleteRefusesPathTraversal(t *testing.T) {
	client, requests := newRecordingClient(t, "kv2")

	if _, err := client.SecretDelete("/app/../../../sys/mounts/secret"); err == nil {
		t.Fatal("expected an error")
	}
	if got := requests(); len(got) != 0 {
		t.Fatalf("traversal path reached Vault: %+v", got)
	}
}

func TestSecretWriteReturnsVaultErrors(t *testing.T) {
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		w.Write([]byte(`{"errors":["1 error occurred:\n\t* permission denied\n\n"]}`))
	})

	err := client.SecretWrite("app/db", map[string]interface{}{"password": "hunter2"})
	if err == nil {
		t.Fatal("expected a denied write to return an error")
	}
	if !strings.Contains(err.Error(), "app/db") || !strings.Contains(err.Error(), "HTTP 403: permission denied") {
		t.Fatalf("expected the error to name the path and the cause, got %v", err)
	}
	if strings.Contains(err.Error(), "\n") {
		t.Fatalf("expected a one-line error, got %q", err)
	}
	if strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("error leaks the secret value: %v", err)
	}
}

func TestSecretWriteReturnsValidationErrors(t *testing.T) {
	client, requests := newRecordingClient(t, "kv2")
	if err := client.SecretWrite("app/../x", map[string]interface{}{"k": "v"}); err == nil {
		t.Fatal("invalid path: expected an error")
	}
	if err := client.SecretWrite("app/db", map[string]interface{}{"json-object": "not json"}); err == nil {
		t.Fatal("invalid json-object: expected an error")
	}
	if err := client.SecretWrite("app/db", map[string]interface{}{"k": "v"}); err != nil {
		t.Fatalf("valid write: %v", err)
	}
	if got := requests(); len(got) != 1 {
		t.Fatalf("expected only the valid write to reach Vault, got %+v", got)
	}
}
