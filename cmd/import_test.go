package cmd

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// runImport runs the real import command against a fake Vault server and
// returns the paths of all write requests the server received.
func runImport(t *testing.T, yaml string) ([]string, error) {
	t.Helper()
	var mu sync.Mutex
	var writes []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasPrefix(r.URL.Path, "/v1/sys/internal/ui/mounts/") {
			w.Write([]byte(`{"data":{"path":"secret/","type":"kv","options":{"version":"2"}}}`))
			return
		}
		if r.Method == http.MethodPut || r.Method == http.MethodPost {
			mu.Lock()
			writes = append(writes, r.URL.Path)
			mu.Unlock()
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)

	dir := t.TempDir()
	file := filepath.Join(dir, "import.yaml")
	tokenFile := filepath.Join(dir, "token")
	os.WriteFile(file, []byte(yaml), 0o600)
	os.WriteFile(tokenFile, []byte("test-token"), 0o600)

	// rootCmd is global: clear flag values left by an earlier run.
	for _, name := range []string{"token", "token-file", "address"} {
		f := rootCmd.PersistentFlags().Lookup(name)
		f.Value.Set("")
		f.Changed = false
	}

	var out bytes.Buffer
	rootCmd.SetOut(&out)
	rootCmd.SetErr(&out)
	rootCmd.SetArgs([]string{"import", "secret/app", file, "--address=" + srv.URL, "--token-file=" + tokenFile})
	t.Cleanup(func() { rootCmd.SetArgs(nil) })

	err := rootCmd.Execute()
	mu.Lock()
	defer mu.Unlock()
	return writes, err
}

func TestImportRejectsPathTraversal(t *testing.T) {
	// Without validation this escapes secret/data/app/ and writes a Vault
	// policy granting full access.
	crafted := `
good:
  key: value
"..":
  "..":
    "..":
      "..":
        sys:
          policy:
            pwned:
              policy: 'path "*" { capabilities = ["sudo","create","read","update","delete","list"] }'
`
	writes, err := runImport(t, crafted)
	if err == nil || !strings.Contains(err.Error(), "refusing to import") {
		t.Fatalf("expected the import to be refused, got %v", err)
	}
	if len(writes) != 0 {
		t.Fatalf("crafted file caused writes: %v", writes)
	}
}

func TestImportWritesUnderPrefix(t *testing.T) {
	writes, err := runImport(t, "A:\n  B:\n    key: value\n")
	if err != nil {
		t.Fatal(err)
	}
	if len(writes) != 1 || writes[0] != "/v1/secret/data/app/A/B" {
		t.Fatalf("unexpected writes: %v", writes)
	}
}
