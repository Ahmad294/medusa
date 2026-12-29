package cmd

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/viper"
)

// Config values that YAML reads as numbers used to panic ("interface {} is
// int, not string").
func TestNumericConfigValuesDoNotPanic(t *testing.T) {
	viper.Reset()
	viper.AutomaticEnv()
	t.Cleanup(viper.Reset)
	t.Setenv("VAULT_TOKEN", "test-token")
	// The environment wins over the config file (CI sets VAULT_ADDR), so
	// clear it: an empty variable counts as unset.
	for _, name := range []string{"VAULT_ADDR", "VAULT_ROLE", "VAULT_NAMESPACE"} {
		t.Setenv(name, "")
	}
	config := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(config, []byte("VAULT_ADDR: 123\nVAULT_NAMESPACE: 2024\nVAULT_ROLE: 7\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	viper.SetConfigFile(config)
	if err := viper.ReadInConfig(); err != nil {
		t.Fatal(err)
	}

	// The address "123" is not a usable server, so the export fails; it
	// must fail with an error, after the config is applied.
	if _, err := runRoot(t, "export", "secret/app"); err == nil {
		t.Fatal("expected an error for the address 123")
	}
	for flag, want := range map[string]string{"address": "123", "namespace": "2024", "role": "7"} {
		if got, _ := rootCmd.PersistentFlags().GetString(flag); got != want {
			t.Fatalf("--%s = %q, want %q", flag, got, want)
		}
	}
}

func TestImportErrorsAreCompact(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasPrefix(r.URL.Path, "/v1/sys/internal/ui/mounts/"):
			w.Write([]byte(`{"data":{"path":"secret/","type":"kv","options":{"version":"2"}}}`))
		case r.Method != http.MethodGet && strings.HasSuffix(r.URL.Path, "/denied"):
			w.WriteHeader(http.StatusForbidden)
			w.Write([]byte(`{"errors":["1 error occurred:\n\t* permission denied\n\n"]}`))
		case r.Method == http.MethodGet:
			// The existence check before writing: nothing is there yet.
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte(`{"errors":[]}`))
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "token")
	file := filepath.Join(dir, "import.yaml")
	if err := os.WriteFile(tokenFile, []byte("test-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	// An invalid json-object entry now refuses the whole import before any
	// write, so only a failing write is left to list here.
	content := "denied:\n  k: secret-value-1\nok:\n  k: secret-value-3\n"
	if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	_, err := runRoot(t, "import", "secret/app", file, "--address="+srv.URL, "--token-file="+tokenFile)
	want := "the import is incomplete: 1 of 2 secret(s) written, 1 problem(s):\n" +
		"  unable to write secret path [app/denied]: HTTP 403: permission denied"
	if err == nil || err.Error() != want {
		t.Fatalf("unexpected error:\n%v", err)
	}
	if strings.Contains(err.Error(), "secret-value") {
		t.Fatal("a value leaked into the error")
	}
}
