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

	"github.com/spf13/pflag"
)

// runImport runs the real import command against a fake Vault server and
// returns the paths of all write requests the server received.
func runImport(t *testing.T, yaml string) ([]string, error) {
	t.Helper()
	return runImportDenying(t, yaml, "")
}

// resetCommandFlags restores every flag the commands and the root command's
// pre-run can set. rootCmd is global, so a value left behind would
// leak into later tests.
func resetCommandFlags() {
	for _, flags := range []*pflag.FlagSet{rootCmd.PersistentFlags(), importCmd.PersistentFlags()} {
		flags.VisitAll(func(f *pflag.Flag) {
			f.Value.Set(f.DefValue)
			f.Changed = false
		})
	}
	for _, c := range rootCmd.Commands() {
		c.Flags().VisitAll(func(f *pflag.Flag) {
			f.Value.Set(f.DefValue)
			f.Changed = false
		})
		// The pre-run sets this on the command it runs.
		c.SilenceUsage = false
	}
	rootCmd.SetArgs(nil)
	rootCmd.SetOut(nil)
	rootCmd.SetErr(nil)
}

// runImportDenying is runImport with a server that answers writes to
// denyPath (if not empty) with 403 permission denied.
func runImportDenying(t *testing.T, yaml, denyPath string) ([]string, error) {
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
			if denyPath != "" && r.URL.Path == denyPath {
				w.WriteHeader(http.StatusForbidden)
				w.Write([]byte(`{"errors":["1 error occurred:\n\t* permission denied\n\n"]}`))
				return
			}
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)

	dir := t.TempDir()
	file := filepath.Join(dir, "import.yaml")
	tokenFile := filepath.Join(dir, "token")
	os.WriteFile(file, []byte(yaml), 0o600)
	os.WriteFile(tokenFile, []byte("test-token"), 0o600)

	// rootCmd is global: clear flag values left by an earlier run, and
	// restore them afterwards so they cannot leak into other tests.
	resetCommandFlags()
	t.Cleanup(resetCommandFlags)

	var out bytes.Buffer
	rootCmd.SetOut(&out)
	rootCmd.SetErr(&out)
	rootCmd.SetArgs([]string{"import", "secret/app", file, "--address=" + srv.URL, "--token-file=" + tokenFile})

	err := rootCmd.Execute()
	mu.Lock()
	defer mu.Unlock()
	return writes, err
}

func TestImportRejectsPathTraversal(t *testing.T) {
	// Without validation, ".." keys escape the kv mount and the json-object
	// injection adds a top-level "policy" field to the request body. On
	// Vault 1.18.5 the first payload created a full-admin policy.
	cases := map[string]string{
		"nested dot-dot keys": `
good:
  key: value
x:
  "..":
    "..":
      "..":
        sys:
          policy:
            pwned:
              json-object: '{"a":"b"},"policy":"path \"*\" { capabilities = [\"create\",\"read\",\"update\",\"delete\",\"list\",\"sudo\"] }"'
`,
		"slash inside one key": `
good:
  key: value
"y/../../../sys/policy/pwned2":
  json-object: '{"a":"b"},"policy":"path \"*\" { capabilities = [\"sudo\"] }"'
`,
	}
	for name, crafted := range cases {
		t.Run(name, func(t *testing.T) {
			writes, err := runImport(t, crafted)
			if err == nil || !strings.Contains(err.Error(), "refusing to import") {
				t.Fatalf("expected the import to be refused, got %v", err)
			}
			if len(writes) != 0 {
				t.Fatalf("crafted file caused writes: %v", writes)
			}
		})
	}
}

func TestImportFailsWhenAWriteIsDenied(t *testing.T) {
	writes, err := runImportDenying(t, "A:\n  ok:\n    k: v\nB:\n  denied:\n    k: v\n", "/v1/secret/data/app/B/denied")
	if err == nil || !strings.Contains(err.Error(), "1 of 2") {
		t.Fatalf("expected the import to fail with 1 of 2 secrets, got %v", err)
	}
	if len(writes) != 2 {
		t.Fatalf("expected both writes to be attempted, got %v", writes)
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
