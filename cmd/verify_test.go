package cmd

import (
	"net/http"
	"strings"
	"testing"
)

// The fake server holds one secret: secret/app/db = {"user":"u"}.

func runVerify(t *testing.T, path, content string) (string, error, *fakeVault) {
	t.Helper()
	f, addr, token := startFakeVault(t, http.StatusOK, kv2Mount)
	out, err := runRoot(t, "verify", path, importFile(t, content), "--address="+addr, "--token-file="+token)
	if w := f.writes(); len(w) != 0 {
		t.Fatalf("verify wrote to the server: %+v", w)
	}
	return out, err, f
}

func TestVerifyMatch(t *testing.T) {
	out, err, _ := runVerify(t, "secret", "medusa_export: 2\nroot: app\nsecrets:\n  - path: app/db\n    data:\n      user: u\n")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(out, "1 secret(s) checked: 1 matched, 0 missing, 0 different, 0 extra") {
		t.Fatalf("unexpected report:\n%s", out)
	}
}

func TestVerifyBelowPrefix(t *testing.T) {
	// Imported with "import secret/app file": the file's paths are below app.
	out, err, _ := runVerify(t, "secret/app", "medusa_export: 2\nroot: db\nsecrets:\n  - path: db\n    data:\n      user: u\n")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

func TestVerifyReportsDifferentKeysNotValues(t *testing.T) {
	out, err, _ := runVerify(t, "secret", "medusa_export: 2\nroot: app\nsecrets:\n  - path: app/db\n    data:\n      user: expected-value-123\n")
	if err == nil || !strings.Contains(err.Error(), "verification failed: 1 problem(s)") {
		t.Fatalf("expected a failure, got %v", err)
	}
	// The whole output: paths and key names, no value from either side.
	want := "DIFFERENT  secret/app/db  (keys: user)\n1 secret(s) checked: 0 matched, 0 missing, 1 different, 0 extra\n"
	if out != want {
		t.Fatalf("unexpected report:\n%s", out)
	}
}

func TestVerifyReportsMissingAndExtra(t *testing.T) {
	out, err, _ := runVerify(t, "secret", "medusa_export: 2\nroot: app\nsecrets:\n  - path: app/other\n    data:\n      k: v\n")
	if err == nil {
		t.Fatalf("expected a failure:\n%s", out)
	}
	for _, want := range []string{"EXTRA      secret/app/db", "MISSING    secret/app/other", "1 missing, 0 different, 1 extra"} {
		if !strings.Contains(out, want) {
			t.Fatalf("report does not contain %q:\n%s", want, out)
		}
	}
}

func TestVerifyNothingOnServer(t *testing.T) {
	out, err, _ := runVerify(t, "secret", "medusa_export: 2\nroot: nothing\nsecrets:\n  - path: nothing/x\n    data:\n      k: v\n")
	if err == nil || !strings.Contains(out, "MISSING    secret/nothing/x") {
		t.Fatalf("expected the secret to be missing, got %v:\n%s", err, out)
	}
}

func TestVerifyLegacyFile(t *testing.T) {
	out, err, _ := runVerify(t, "secret", "app:\n  db:\n    user: u\n")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(out, "does not record the exported path") || !strings.Contains(out, "1 matched") {
		t.Fatalf("unexpected report:\n%s", out)
	}
}

func TestVerifyLegacyJSONObject(t *testing.T) {
	// A legacy json-object entry is compared as the secret import writes.
	out, err, _ := runVerify(t, "secret", "app:\n  db:\n    json-object: '{\"user\":\"u\"}'\n")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}
