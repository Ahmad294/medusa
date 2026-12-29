package cmd

import (
	"net/http"
	"reflect"
	"strings"
	"testing"
)

// The fake server holds one secret, secret/app/db. The file below has it
// and a new secret.
const clashFile = "medusa_export: 2\nsecrets:\n  - path: db\n    data:\n      user: file-value-1\n  - path: new\n    data:\n      k: file-value-2\n"

func runImportFake(t *testing.T, mount, content string, flags ...string) (string, error, *fakeVault) {
	t.Helper()
	f, addr, token := startFakeVault(t, http.StatusOK, mount)
	args := append([]string{"import", "secret/app", importFile(t, content), "--address=" + addr, "--token-file=" + token}, flags...)
	out, err := runRoot(t, args...)
	return out, err, f
}

func writePaths(f *fakeVault) []string {
	var p []string
	for _, w := range f.writes() {
		p = append(p, w.path)
	}
	return p
}

func TestImportRefusesExistingSecrets(t *testing.T) {
	out, err, f := runImportFake(t, kv2Mount, clashFile)
	if err == nil {
		t.Fatalf("import succeeded although secret/app/db exists:\n%s", out)
	}
	want := "refusing to import, nothing was written: 1 secret(s) already exist on the server:\n  secret/app/db\nUse --if-exists=skip"
	if !strings.HasPrefix(err.Error(), want) {
		t.Fatalf("unexpected error:\n%v", err)
	}
	if w := f.writes(); len(w) != 0 {
		t.Fatalf("wrote although a secret exists: %+v", w)
	}
	// The check reads metadata only: an import token needs no access to
	// the values on the target.
	if got := f.reads(); !reflect.DeepEqual(got, []string{"/v1/secret/metadata/app/db", "/v1/secret/metadata/app/new"}) {
		t.Fatalf("unexpected reads: %v", got)
	}
	if strings.Contains(out+err.Error(), "file-value") {
		t.Fatal("a value was printed")
	}
}

func TestImportSkipExisting(t *testing.T) {
	out, err, f := runImportFake(t, kv2Mount, clashFile, "--if-exists=skip")
	if err != nil {
		t.Fatal(err)
	}
	w := f.writes()
	if len(w) != 1 || w[0].path != "/v1/secret/data/app/new" || w[0].body != `{"data":{"k":"file-value-2"},"options":{"cas":0}}` {
		t.Fatalf("expected one create-only write of app/new, got %+v", w)
	}
	for _, s := range []string{"Secret already exists, left unchanged: secret/app/db", "1 secret(s) written, 1 left unchanged because they already exist"} {
		if !strings.Contains(out, s) {
			t.Fatalf("output does not contain %q:\n%s", s, out)
		}
	}
}

func TestImportOverwriteNeedsNoCheck(t *testing.T) {
	_, err, f := runImportFake(t, kv2Mount, clashFile, "--if-exists=overwrite")
	if err != nil {
		t.Fatal(err)
	}
	// Each value, then its metadata reset to the file's (here: none), so
	// a replaced secret matches the file completely.
	want := []string{"/v1/secret/data/app/db", "/v1/secret/metadata/app/db", "/v1/secret/data/app/new", "/v1/secret/metadata/app/new"}
	if got := writePaths(f); !reflect.DeepEqual(got, want) {
		t.Fatalf("unexpected writes: %v", got)
	}
	for _, w := range f.writes() {
		if strings.Contains(w.body, `"cas"`) {
			t.Fatalf("overwrite used check-and-set: %s", w.body)
		}
		if strings.Contains(w.path, "/metadata/") && w.body != `{"cas_required":false,"custom_metadata":{},"delete_version_after":"0s","max_versions":0}` {
			t.Fatalf("metadata not reset: %s", w.body)
		}
	}
	if r := f.reads(); len(r) != 0 {
		t.Fatalf("overwrite read the target: %v", r)
	}
}

func TestImportDryRun(t *testing.T) {
	cases := []struct {
		ifExists, out string
		fails         bool
	}{
		{"fail", "EXISTS     secret/app/db\nCREATE     secret/app/new\n", true},
		{"skip", "SKIP       secret/app/db\nCREATE     secret/app/new\nDry run, nothing was written: 1 to create, 0 to overwrite, 1 to leave unchanged\n", false},
		{"overwrite", "OVERWRITE  secret/app/db\nCREATE     secret/app/new\nDry run, nothing was written: 1 to create, 1 to overwrite, 0 to leave unchanged\n", false},
	}
	for _, c := range cases {
		t.Run(c.ifExists, func(t *testing.T) {
			out, err, f := runImportFake(t, kv2Mount, clashFile, "--dry-run", "--if-exists="+c.ifExists)
			if (err != nil) != c.fails {
				t.Fatalf("error = %v, want failure %v", err, c.fails)
			}
			if out != c.out {
				t.Fatalf("unexpected output:\n%s", out)
			}
			if w := f.writes(); len(w) != 0 {
				t.Fatalf("dry run wrote: %+v", w)
			}
		})
	}
}

func TestImportDryRunWithoutClashes(t *testing.T) {
	out, err, f := runImportFake(t, kv2Mount, "medusa_export: 2\nsecrets:\n  - path: new\n    data:\n      k: v\n", "--dry-run")
	if err != nil {
		t.Fatal(err)
	}
	if out != "CREATE     secret/app/new\nDry run, nothing was written: 1 to create, 0 to overwrite, 0 to leave unchanged\n" {
		t.Fatalf("unexpected output:\n%s", out)
	}
	if w := f.writes(); len(w) != 0 {
		t.Fatalf("dry run wrote: %+v", w)
	}
}

func TestImportInvalidIfExists(t *testing.T) {
	_, err, f := runImportFake(t, kv2Mount, clashFile, "--if-exists=replace")
	if err == nil || !strings.Contains(err.Error(), `invalid --if-exists "replace"`) {
		t.Fatalf("expected an invalid value error, got %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.requests) != 0 {
		t.Fatalf("contacted the server: %+v", f.requests)
	}
}

func TestImportUncheckableSecretWritesNothing(t *testing.T) {
	file := "medusa_export: 2\nsecrets:\n  - path: new\n    data:\n      k: v\n  - path: denied\n    data:\n      k: v\n"
	_, err, f := runImportFake(t, kv2Mount, file)
	if err == nil || !strings.Contains(err.Error(), "could not check whether the secrets already exist") ||
		!strings.Contains(err.Error(), "secret/app/denied: HTTP 403: permission denied") {
		t.Fatalf("expected a check error, got %v", err)
	}
	if w := f.writes(); len(w) != 0 {
		t.Fatalf("wrote without a complete check: %+v", w)
	}
}

func TestImportSecretCreatedAfterCheck(t *testing.T) {
	file := "medusa_export: 2\nsecrets:\n  - path: new\n    data:\n      k: v\n  - path: race\n    data:\n      k: v\n"

	// Default: the server refuses to replace it and the import fails.
	_, err, _ := runImportFake(t, kv2Mount, file)
	if err == nil || !strings.Contains(err.Error(), "unable to write secret path [app/race]: already exists on the server, left unchanged") {
		t.Fatalf("expected a check-and-set failure, got %v", err)
	}

	// skip: it is left unchanged, as if it had existed at the check.
	out, err, _ := runImportFake(t, kv2Mount, file, "--if-exists=skip")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "Secret already exists, left unchanged: secret/app/race") {
		t.Fatalf("unexpected output:\n%s", out)
	}
}

func TestImportKV1ChecksTheSecret(t *testing.T) {
	_, err, f := runImportFake(t, kv1Mount, "medusa_export: 2\nsecrets:\n  - path: new\n    data:\n      k: v\n")
	if err != nil {
		t.Fatal(err)
	}
	if got := f.reads(); !reflect.DeepEqual(got, []string{"/v1/secret/app/new"}) {
		t.Fatalf("unexpected reads: %v", got)
	}
	// KV v1 has no check-and-set.
	if w := f.writes(); len(w) != 1 || w[0].body != `{"k":"v"}` {
		t.Fatalf("unexpected writes: %+v", w)
	}
}

func TestImportInvalidLegacyEntryWritesNothing(t *testing.T) {
	// One broken json-object used to fail alone while the rest was written.
	_, err, f := runImportFake(t, kv2Mount, "a:\n  k: v\nb:\n  json-object: 'not json'\n")
	if err == nil || !strings.Contains(err.Error(), "refusing to import: secret path [app/b]") {
		t.Fatalf("expected the file to be refused, got %v", err)
	}
	if w := f.writes(); len(w) != 0 {
		t.Fatalf("wrote part of a broken file: %+v", w)
	}
}

func TestImportDryRunOverwriteCheckDeniedHint(t *testing.T) {
	out, err, f := runImportFake(t, kv2Mount, "medusa_export: 2\nsecrets:\n  - path: denied\n    data:\n      k: file-value-1\n", "--dry-run", "--if-exists=overwrite")
	if err == nil {
		t.Fatalf("dry run succeeded although the check was denied:\n%s", out)
	}
	if want := "(a dry run needs read on secret/metadata (KV v1: on the secret paths) to show what would be replaced)"; !strings.Contains(err.Error(), want) {
		t.Fatalf("error does not contain %q:\n%v", want, err)
	}
	if strings.Contains(err.Error(), "use --if-exists=overwrite") {
		t.Fatalf("the hint tells the user to pass a flag they already passed:\n%v", err)
	}
	if w := f.writes(); len(w) != 0 {
		t.Fatalf("dry run wrote: %+v", w)
	}
}

func TestImportCheckDeniedHintWithoutDryRun(t *testing.T) {
	_, err, _ := runImportFake(t, kv2Mount, "medusa_export: 2\nsecrets:\n  - path: denied\n    data:\n      k: file-value-1\n")
	if err == nil || !strings.Contains(err.Error(), "(use --if-exists=overwrite to import without this check)") {
		t.Fatalf("unexpected error: %v", err)
	}
}
