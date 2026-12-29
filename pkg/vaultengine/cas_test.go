package vaultengine

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/hashicorp/vault/api"
)

func TestSecretExistsMetadataOnly(t *testing.T) {
	cases := []struct {
		name, body string
		want       bool
	}{
		{"metadata only", `{"data":{"current_version":0,"custom_metadata":{"owner":"a"},"versions":{}}}`, false},
		{"latest version deleted", `{"data":{"current_version":1,"versions":{"1":{"deletion_time":"2026-01-01T00:00:00Z","destroyed":false}}}}`, true},
		{"latest version destroyed", `{"data":{"current_version":2,"versions":{"2":{"deletion_time":"","destroyed":true}}}}`, true},
		{"no current_version", `{"data":{"versions":{}}}`, true},
		{"current_version not a number", `{"data":{"current_version":"x"}}`, true},
		{"negative current_version", `{"data":{"current_version":-1}}`, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/v1/secret/metadata/app/db" {
					t.Errorf("unexpected request %s", r.URL.Path)
				}
				w.Header().Set("Content-Type", "application/json")
				w.Write([]byte(c.body))
			})
			got, err := client.SecretExists("app/db")
			if err != nil {
				t.Fatal(err)
			}
			if got != c.want {
				t.Fatalf("SecretExists = %v, want %v", got, c.want)
			}
		})
	}
}

func TestCurrentVersionOfFloat(t *testing.T) {
	for v, want := range map[float64]bool{0: true, 3: true, 1.5: false, -2: false} {
		meta := &api.Secret{Data: map[string]interface{}{"current_version": v}}
		if _, ok := currentVersionOf(meta); ok != want {
			t.Errorf("current_version %v: ok = %v, want %v", v, ok, want)
		}
	}
}

func TestSecretExistsKV1Unchanged(t *testing.T) {
	// KV v1 has no metadata: any readable secret exists, whatever it holds.
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/secret/app/db" {
			t.Errorf("unexpected request %s", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"data":{"current_version":0}}`))
	})
	client.SetEngineType(KV1)
	if got, err := client.SecretExists("app/db"); err != nil || !got {
		t.Fatalf("SecretExists = %v, %v; want true", got, err)
	}
}

// casServer is a fake KV v2 mount that requires check-and-set. meta is the
// answer to the metadata read: a JSON body, "404" or "403". retry is the
// answer to the write that carries a cas option: "ok" or "mismatch".
func casServer(t *testing.T, meta, retry string) (*Client, func() []recordedRequest) {
	t.Helper()
	var mu sync.Mutex
	var requests []recordedRequest
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		requests = append(requests, recordedRequest{r.Method, r.URL.Path, string(body)})
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet:
			switch meta {
			case "404":
				w.WriteHeader(http.StatusNotFound)
				w.Write([]byte(`{"errors":[]}`))
			case "403":
				w.WriteHeader(http.StatusForbidden)
				w.Write([]byte(`{"errors":["1 error occurred:\n\t* permission denied\n\n"]}`))
			default:
				w.Write([]byte(meta))
			}
		case !strings.Contains(string(body), `"cas"`):
			w.WriteHeader(http.StatusBadRequest)
			w.Write([]byte(`{"errors":["check-and-set parameter required for this call"]}`))
		case retry == "mismatch":
			w.WriteHeader(http.StatusBadRequest)
			w.Write([]byte(`{"errors":["check-and-set parameter did not match the current version"]}`))
		default:
			w.Write([]byte(`{"data":{"version":1}}`))
		}
	})
	return client, func() []recordedRequest {
		mu.Lock()
		defer mu.Unlock()
		return append([]recordedRequest(nil), requests...)
	}
}

func TestOverwriteOnCASRequiredMount(t *testing.T) {
	cases := []struct {
		name, meta, wantBody string
	}{
		{"existing secret", `{"data":{"current_version":4}}`, `{"data":{"k":"v"},"options":{"cas":4}}`},
		{"new secret", "404", `{"data":{"k":"v"},"options":{"cas":0}}`},
		{"metadata only", `{"data":{"current_version":0,"custom_metadata":{"o":"a"}}}`, `{"data":{"k":"v"},"options":{"cas":0}}`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			client, requests := casServer(t, c.meta, "ok")
			if err := client.WriteSecret("app/db", map[string]interface{}{"k": "v"}); err != nil {
				t.Fatal(err)
			}
			got := requests()
			if len(got) != 3 {
				t.Fatalf("expected write, metadata read, retry; got %+v", got)
			}
			if got[1].method != http.MethodGet || got[1].path != "/v1/secret/metadata/app/db" {
				t.Fatalf("expected a metadata read, got %+v", got[1])
			}
			if got[2].path != "/v1/secret/data/app/db" || got[2].body != c.wantBody {
				t.Fatalf("unexpected retry %+v", got[2])
			}
		})
	}
}

func TestOverwriteCASRetryMismatchIsNotRetried(t *testing.T) {
	client, requests := casServer(t, `{"data":{"current_version":4}}`, "mismatch")
	err := client.WriteSecret("app/db", map[string]interface{}{"k": "hunter2"})
	if !errors.Is(err, ErrChangedDuringImport) {
		t.Fatalf("expected ErrChangedDuringImport, got %v", err)
	}
	if errors.Is(err, ErrSecretExists) {
		t.Fatal("a changed secret must not be reported as left unchanged by a create-only write")
	}
	want := "unable to write secret path [app/db]: changed on the server during the import"
	if !strings.HasPrefix(err.Error(), want) || strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("unexpected error %q", err)
	}
	if got := requests(); len(got) != 3 {
		t.Fatalf("expected exactly one retry, got %+v", got)
	}
}

func TestOverwriteCASRequiredMetadataDenied(t *testing.T) {
	client, requests := casServer(t, "403", "ok")
	err := client.WriteSecret("app/db", map[string]interface{}{"k": "v"})
	want := "unable to write secret path [app/db]: HTTP 400: check-and-set parameter required for this call (the target requires check-and-set; overwrite needs read on secret/metadata to find the current version)"
	if err == nil || err.Error() != want {
		t.Fatalf("unexpected error:\n%v\nwant:\n%s", err, want)
	}
	if got := requests(); len(got) != 2 {
		t.Fatalf("expected no retry after a denied metadata read, got %+v", got)
	}
}

func TestKV1DoesNotRetryCASRequired(t *testing.T) {
	client, requests := casServer(t, `{"data":{"current_version":4}}`, "ok")
	client.SetEngineType(KV1)
	// KV v1 never sends cas, so the fake server refuses it: no retry.
	if err := client.WriteSecret("app/db", map[string]interface{}{"k": "v"}); err == nil {
		t.Fatal("expected the refused write to fail")
	}
	if got := requests(); len(got) != 1 {
		t.Fatalf("KV v1 retried: %+v", got)
	}
}
