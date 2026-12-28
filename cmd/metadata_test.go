package cmd

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// metaVault serves a mount of the given version holding secret m/s with
// metadata. Writes to m/denied/... are refused. It records every write.
type metaVault struct {
	mu     sync.Mutex
	writes []request
	addr   string
	token  string
}

func startMetaVault(t *testing.T, mount string) *metaVault {
	t.Helper()
	v := &metaVault{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPut || r.Method == http.MethodPost {
			v.mu.Lock()
			v.writes = append(v.writes, request{r.Method, r.URL.Path, string(body)})
			v.mu.Unlock()
			if strings.Contains(r.URL.Path, "/denied") && strings.Contains(r.URL.Path, "/metadata/") {
				w.WriteHeader(http.StatusForbidden)
				w.Write([]byte(`{"errors":["permission denied"]}`))
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		switch {
		case strings.HasPrefix(r.URL.Path, "/v1/sys/internal/ui/mounts/"):
			w.Write([]byte(mount))
		case r.URL.Query().Get("list") == "true":
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte(`{"errors":[]}`))
		case r.URL.Path == "/v1/secret/data/m/s":
			w.Write([]byte(`{"data":{"data":{"k":"secret-value"},"metadata":{"deletion_time":"","destroyed":false}}}`))
		case r.URL.Path == "/v1/secret/metadata/m/s":
			w.Write([]byte(`{"data":{"current_version":3,"max_versions":5,"cas_required":false,"delete_version_after":"720h0m0s","custom_metadata":{"owner":"payments"}}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte(`{"errors":[]}`))
		}
	}))
	t.Cleanup(srv.Close)
	v.addr = srv.URL
	v.token = filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(v.token, []byte("test-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	return v
}

func (v *metaVault) run(t *testing.T, args ...string) (string, error) {
	t.Helper()
	return runRoot(t, append(args, "--address="+v.addr, "--token-file="+v.token)...)
}

const withMeta = `medusa_export: 2
root: m/s
secrets:
  - path: m/s
    data:
      k: secret-value
    metadata:
      max_versions: 5
      cas_required: false
      delete_version_after: 720h0m0s
      custom_metadata:
        owner: payments
`

func TestExportWritesMetadata(t *testing.T) {
	v := startMetaVault(t, kv2Mount)
	out := filepath.Join(t.TempDir(), "export.yaml")
	if _, err := v.run(t, "export", "secret/m/s", "--output", out); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(out)
	if string(data) != withMeta {
		t.Fatalf("unexpected export:\n%s", data)
	}
}

func TestExportDisplayKeysOnlyHidesCustomMetadata(t *testing.T) {
	v := startMetaVault(t, kv2Mount)
	file := filepath.Join(t.TempDir(), "export.yaml")
	if _, err := v.run(t, "export", "secret/m/s", "--display-keys-only", "--output", file); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(file)
	out := string(data)
	if strings.Contains(out, "payments") || strings.Contains(out, "secret-value") || !strings.Contains(out, "owner: '********'") {
		t.Fatalf("values not hidden:\n%s", out)
	}
}

func TestImportWritesMetadataAfterValue(t *testing.T) {
	v := startMetaVault(t, kv2Mount)
	if _, err := v.run(t, "import", "secret/new", importFile(t, withMeta)); err != nil {
		t.Fatal(err)
	}
	want := []request{
		{http.MethodPut, "/v1/secret/data/new/m/s", `{"data":{"k":"secret-value"},"options":{"cas":0}}`},
		{http.MethodPut, "/v1/secret/metadata/new/m/s", `{"cas_required":false,"custom_metadata":{"owner":"payments"},"delete_version_after":"720h0m0s","max_versions":5}`},
	}
	if len(v.writes) != 2 || v.writes[0] != want[0] || v.writes[1] != want[1] {
		t.Fatalf("unexpected writes:\n%+v", v.writes)
	}
}

func TestImportWithoutMetadataWritesOnlyValues(t *testing.T) {
	v := startMetaVault(t, kv2Mount)
	if _, err := v.run(t, "import", "secret/new", importFile(t, "medusa_export: 2\nsecrets:\n  - path: a\n    data:\n      k: v\n")); err != nil {
		t.Fatal(err)
	}
	if len(v.writes) != 1 || strings.Contains(v.writes[0].path, "/metadata/") {
		t.Fatalf("unexpected writes: %+v", v.writes)
	}
}

func TestImportMetadataIntoKV1IsRefused(t *testing.T) {
	v := startMetaVault(t, kv1Mount)
	_, err := v.run(t, "import", "secret/new", importFile(t, withMeta))
	if err == nil || !strings.Contains(err.Error(), "refusing to import, nothing was written: 1 secret(s) in the file have KV v2 metadata") ||
		!strings.Contains(err.Error(), "secret/new/m/s") {
		t.Fatalf("expected a refusal, got %v", err)
	}
	if len(v.writes) != 0 {
		t.Fatalf("wrote to a KV v1 mount: %+v", v.writes)
	}
}

func TestImportMetadataWriteFailure(t *testing.T) {
	v := startMetaVault(t, kv2Mount)
	_, err := v.run(t, "import", "secret/denied", importFile(t, withMeta))
	if err == nil || !strings.Contains(err.Error(), "the import is incomplete: 1 of 1 secret(s) written, 1 problem(s):") ||
		!strings.Contains(err.Error(), "unable to write the metadata of secret path [denied/m/s]: HTTP 403: permission denied") {
		t.Fatalf("expected a metadata failure, got %v", err)
	}
	if want := "\nvalues without their metadata are on the server; once the cause is fixed, re-run with --if-exists=overwrite to complete them"; !strings.HasSuffix(err.Error(), want) {
		t.Fatalf("the error does not end with the re-run hint:\n%v", err)
	}
	if strings.Contains(err.Error(), "payments") || strings.Contains(err.Error(), "secret-value") {
		t.Fatalf("a value was printed: %v", err)
	}
}

func TestImportRefusesCustomMetadataOverServerLimits(t *testing.T) {
	file := strings.Replace(withMeta, "owner: payments", "owner: "+strings.Repeat("p", 513), 1)
	v := startMetaVault(t, kv2Mount)
	_, err := v.run(t, "import", "secret/new", importFile(t, file))
	if err == nil || !strings.Contains(err.Error(), `metadata field "custom_metadata": value for key "owner" is longer than 512 bytes`) {
		t.Fatalf("expected the file to be refused, got %v", err)
	}
	if strings.Contains(err.Error(), "ppppp") {
		t.Fatalf("the value was printed: %v", err)
	}
	if len(v.writes) != 0 {
		t.Fatalf("wrote although the file is refused: %+v", v.writes)
	}
}

func TestVerifyComparesMetadata(t *testing.T) {
	v := startMetaVault(t, kv2Mount)
	if out, err := v.run(t, "verify", "secret", importFile(t, withMeta)); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	changed := strings.Replace(withMeta, "max_versions: 5", "max_versions: 10", 1)
	out, err := v.run(t, "verify", "secret", importFile(t, changed))
	if err == nil || out != "DIFFERENT  secret/m/s  (metadata: max_versions)\n1 secret(s) checked: 0 matched, 0 missing, 1 different, 0 extra\n" {
		t.Fatalf("expected a metadata difference, got %v:\n%s", err, out)
	}
	if len(v.writes) != 0 {
		t.Fatalf("verify wrote: %+v", v.writes)
	}
}
