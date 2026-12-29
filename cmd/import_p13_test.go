package cmd

import (
	"net/http"
	"strings"
	"testing"
)

func TestImportRefusesPathKeyInKV1(t *testing.T) {
	for name, content := range map[string]string{
		"versioned": "medusa_export: 2\nsecrets:\n  - path: a\n    data:\n      path: dummy-1\n  - path: b\n    data:\n      k: dummy-2\n  - path: c/d\n    data:\n      path: dummy-3\n",
		"legacy":    "a:\n  path: dummy-1\nb:\n  k: dummy-2\nc:\n  d:\n    json-object: '{\"path\":\"dummy-3\"}'\n",
	} {
		t.Run(name, func(t *testing.T) {
			f, addr, token := startFakeVault(t, http.StatusOK, kv1Mount)
			_, err := runRoot(t, "import", "secret/app", importFile(t, content), "--address="+addr, "--token-file="+token)
			want := `refusing to import: KV v1 cannot store a top-level key named "path" (OpenBao replaces it with the secret's path); affected secrets: secret/app/a, secret/app/c/d`
			if err == nil || err.Error() != want {
				t.Fatalf("unexpected error: %v", err)
			}
			if w := f.writes(); len(w) != 0 {
				t.Fatalf("expected no writes, got %+v", w)
			}
		})
	}
}

func TestImportPathKeyInKV2(t *testing.T) {
	f, addr, token := startFakeVault(t, http.StatusOK, kv2Mount)
	file := importFile(t, "medusa_export: 2\nsecrets:\n  - path: a\n    data:\n      path: dummy-1\n")
	if _, err := runRoot(t, "import", "secret/app", file, "--address="+addr, "--token-file="+token); err != nil {
		t.Fatal(err)
	}
	if w := f.writes(); len(w) != 1 || w[0].body != `{"data":{"path":"dummy-1"},"options":{"cas":0}}` {
		t.Fatalf("unexpected writes: %+v", w)
	}
}

func TestImportReportsSkippedSecrets(t *testing.T) {
	f, addr, token := startFakeVault(t, http.StatusOK, kv2Mount)
	file := importFile(t, "medusa_export: 2\nsecrets:\n  - path: kept\n    data:\n      k: dummy-1\nskipped:\n  - path: gone\n    reason: latest version is deleted\n")
	printed, err := runRoot(t, "import", "secret/app", file, "--address="+addr, "--token-file="+token)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(printed, "WARNING: left out by the export, not imported: gone (latest version is deleted)") {
		t.Fatalf("skipped secret not reported on stderr: %q", printed)
	}
	for _, w := range f.writes() {
		if strings.Contains(w.path, "gone") {
			t.Fatalf("skipped secret was written: %+v", w)
		}
	}
	if len(f.writes()) != 1 {
		t.Fatalf("expected one write, got %+v", f.writes())
	}
}
