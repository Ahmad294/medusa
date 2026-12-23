package cmd

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// runRoot runs the root command with args and returns everything it printed
// through cobra.
func runRoot(t *testing.T, args ...string) (string, error) {
	t.Helper()
	resetCommandFlags()
	t.Cleanup(resetCommandFlags)
	var out bytes.Buffer
	rootCmd.SetOut(&out)
	rootCmd.SetErr(&out)
	rootCmd.SetArgs(args)
	err := rootCmd.Execute()
	return out.String(), err
}

func TestArgumentErrorShowsUsage(t *testing.T) {
	out, err := runRoot(t, "export")
	if err == nil {
		t.Fatal("expected an error for a missing argument")
	}
	if !strings.Contains(out, "Usage:") {
		t.Fatalf("expected the usage text for a usage mistake, got %q", out)
	}
}

func TestRuntimeErrorDoesNotShowUsageOrPrintError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"data":{"path":"secret/","type":"kv","options":{"version":"2"}}}`))
	}))
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokenFile, []byte("test-token"), 0o600); err != nil {
		t.Fatal(err)
	}

	out, err := runRoot(t, "import", "secret/app", filepath.Join(dir, "missing.yaml"),
		"--address="+srv.URL, "--token-file="+tokenFile)
	if err == nil {
		t.Fatal("expected an error for a missing file")
	}
	// main prints the error once, to stderr. Cobra must print nothing.
	if out != "" {
		t.Fatalf("expected no output from cobra, got %q", out)
	}
}

func TestFailedExportWritesNoFile(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasPrefix(r.URL.Path, "/v1/sys/internal/ui/mounts/"):
			w.Write([]byte(`{"data":{"path":"secret/","type":"kv","options":{"version":"2"}}}`))
		case r.URL.Query().Get("list") == "true":
			w.Write([]byte(`{"data":{"keys":["denied","ok"]}}`))
		case r.URL.Path == "/v1/secret/data/app/ok":
			w.Write([]byte(`{"data":{"data":{"k":"v"},"metadata":{"deletion_time":"","destroyed":false}}}`))
		default:
			w.WriteHeader(http.StatusForbidden)
			w.Write([]byte(`{"errors":["permission denied"]}`))
		}
	}))
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokenFile, []byte("test-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(dir, "export.yaml")

	_, err := runRoot(t, "export", "secret/app", "--output", output,
		"--address="+srv.URL, "--token-file="+tokenFile)
	if err == nil || !strings.Contains(err.Error(), "secret/app/denied") {
		t.Fatalf("expected the export to fail naming secret/app/denied, got %v", err)
	}
	if _, statErr := os.Stat(output); !os.IsNotExist(statErr) {
		t.Fatalf("a failed export must not write the output file (stat: %v)", statErr)
	}
}
