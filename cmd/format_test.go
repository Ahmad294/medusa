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

func TestImportVersionedFileWritesExactly(t *testing.T) {
	f, addr, token := startFakeVault(t, http.StatusOK, kv2Mount)
	file := importFile(t, "medusa_export: 2\nsecrets:\n  - path: db\n    data:\n      big: 12345678901234567890\n      n: null\n      json-object: '{\"a\":1}'\n      other: x\n  - path: empty\n    data: {}\n")
	if _, err := runRoot(t, "import", "secret/new", file, "--address="+addr, "--token-file="+token); err != nil {
		t.Fatal(err)
	}
	w := f.writes()
	if len(w) != 2 {
		t.Fatalf("expected 2 writes, got %+v", w)
	}
	byPath := map[string]string{}
	for _, r := range w {
		byPath[r.path] = r.body
	}
	db := byPath["/v1/secret/data/new/db"]
	for _, want := range []string{`"big":12345678901234567890`, `"n":null`, `"json-object":"{\"a\":1}"`, `"other":"x"`} {
		if !strings.Contains(db, want) {
			t.Fatalf("write body %s does not contain %s", db, want)
		}
	}
	// Create-only: check-and-set version 0.
	if got := byPath["/v1/secret/data/new/empty"]; got != `{"data":{},"options":{"cas":0}}` {
		t.Fatalf("empty secret written as %s", got)
	}
}

func TestImportLegacyFileKeepsJSONObjectHandling(t *testing.T) {
	f, addr, token := startFakeVault(t, http.StatusOK, kv2Mount)
	file := importFile(t, "db:\n  json-object: '{\"a\":1}'\n")
	if _, err := runRoot(t, "import", "secret/new", file, "--address="+addr, "--token-file="+token); err != nil {
		t.Fatal(err)
	}
	if w := f.writes(); len(w) != 1 || w[0].body != `{"data":{"a":1},"options":{"cas":0}}` {
		t.Fatalf("legacy json-object not expanded: %+v", w)
	}
}

func TestExportReportsSkippedSecrets(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasPrefix(r.URL.Path, "/v1/sys/internal/ui/mounts/"):
			w.Write([]byte(kv2Mount))
		case r.URL.Query().Get("list") == "true":
			w.Write([]byte(`{"data":{"keys":["gone","kept"]}}`))
		case r.URL.Path == "/v1/secret/data/app/kept":
			w.Write([]byte(`{"data":{"data":{"k":"v"},"metadata":{"deletion_time":"","destroyed":false}}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte(`{"data":{"data":null,"metadata":{"deletion_time":"2026-01-01T00:00:00Z","destroyed":false}}}`))
		}
	}))
	t.Cleanup(srv.Close)
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte("test-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "export.yaml")

	printed, err := runRoot(t, "export", "secret/app", "--output", out, "--address="+srv.URL, "--token-file="+tokenFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(printed, "WARNING: not exported: secret/app/gone (latest version is deleted)") {
		t.Fatalf("skipped secret not reported on stderr: %q", printed)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "skipped:\n  - path: app/gone\n    reason: latest version is deleted\n") {
		t.Fatalf("skipped secret not listed in the file:\n%s", data)
	}
}

func TestExportWritesVersionedFile(t *testing.T) {
	_, addr, token := startFakeVault(t, http.StatusOK, kv2Mount)
	out := filepath.Join(t.TempDir(), "export.json")
	if _, err := runRoot(t, "export", "secret/app", "--format", "json", "--output", out, "--address="+addr, "--token-file="+token); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	want := "{\n  \"medusa_export\": 2,\n  \"root\": \"app\",\n  \"secrets\": [\n    {\n      \"path\": \"app/db\",\n      \"data\": {\n        \"user\": \"u\"\n      }\n    }\n  ]\n}\n"
	if !bytes.Equal(data, []byte(want)) {
		t.Fatalf("got:\n%s", data)
	}
}
