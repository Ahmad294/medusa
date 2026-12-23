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

type request struct{ method, path, body string }

// fakeVault serves a mount lookup answer, a folder "app" with one secret
// "db", and records every request.
type fakeVault struct {
	mu       sync.Mutex
	requests []request
}

func (f *fakeVault) writes() []request {
	f.mu.Lock()
	defer f.mu.Unlock()
	var w []request
	for _, r := range f.requests {
		if r.method == http.MethodPut || r.method == http.MethodPost {
			w = append(w, r)
		}
	}
	return w
}

func (f *fakeVault) reads() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var r []string
	for _, req := range f.requests {
		if req.method == http.MethodGet && !strings.Contains(req.path, "/sys/internal/ui/mounts/") {
			r = append(r, req.path)
		}
	}
	return r
}

// startFakeVault returns the server address and a token file.
func startFakeVault(t *testing.T, mountStatus int, mountBody string) (*fakeVault, string, string) {
	t.Helper()
	f := &fakeVault{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.requests = append(f.requests, request{r.Method, r.URL.Path, string(body)})
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		list := r.URL.Query().Get("list") == "true"
		switch {
		case strings.HasSuffix(r.URL.Path, "/denied"):
			w.WriteHeader(http.StatusForbidden)
			w.Write([]byte(`{"errors":["1 error occurred:\n\t* permission denied\n\n"]}`))
		case r.Method != http.MethodGet && strings.HasSuffix(r.URL.Path, "/race"):
			// A secret created by someone else after the check.
			w.WriteHeader(http.StatusBadRequest)
			w.Write([]byte(`{"errors":["check-and-set parameter did not match the current version"]}`))
		case strings.HasPrefix(r.URL.Path, "/v1/sys/internal/ui/mounts/"):
			w.WriteHeader(mountStatus)
			w.Write([]byte(mountBody))
		case list && r.URL.Path == "/v1/secret/metadata/app":
			w.Write([]byte(`{"data":{"keys":["db"]}}`))
		case list:
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte(`{"errors":[]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/secret/data/app/db":
			w.Write([]byte(`{"data":{"data":{"user":"u"},"metadata":{"deletion_time":"","destroyed":false}}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1/secret/metadata/app/db":
			w.Write([]byte(`{"data":{"current_version":1,"versions":{"1":{"deletion_time":"","destroyed":false}}}}`))
		case r.Method == http.MethodGet:
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte(`{"errors":[]}`))
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	t.Cleanup(srv.Close)
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte("test-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	return f, srv.URL, tokenFile
}

const (
	kv1Mount = `{"data":{"path":"secret/","type":"kv","options":{"version":"1"}}}`
	kv2Mount = `{"data":{"path":"secret/","type":"kv","options":{"version":"2"}}}`
)

func importFile(t *testing.T, content string) string {
	t.Helper()
	file := filepath.Join(t.TempDir(), "import.yaml")
	if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return file
}

func TestImportDetectsKV1(t *testing.T) {
	f, addr, token := startFakeVault(t, http.StatusOK, kv1Mount)
	_, err := runRoot(t, "import", "secret/app", importFile(t, "A:\n  k: v\n"), "--address="+addr, "--token-file="+token)
	if err != nil {
		t.Fatal(err)
	}
	w := f.writes()
	// KV v1: no data/ infix and no {"data": ...} wrapper.
	if len(w) != 1 || w[0].path != "/v1/secret/app/A" || strings.Contains(w[0].body, `"data"`) {
		t.Fatalf("expected one KV v1 write to /v1/secret/app/A, got %+v", w)
	}
}

func TestImportDetectsKV2(t *testing.T) {
	f, addr, token := startFakeVault(t, http.StatusOK, kv2Mount)
	_, err := runRoot(t, "import", "secret/app", importFile(t, "A:\n  k: v\n"), "--address="+addr, "--token-file="+token)
	if err != nil {
		t.Fatal(err)
	}
	w := f.writes()
	if len(w) != 1 || w[0].path != "/v1/secret/data/app/A" || !strings.Contains(w[0].body, `"data"`) {
		t.Fatalf("expected one KV v2 write to /v1/secret/data/app/A, got %+v", w)
	}
}

func TestEngineTypeMismatchIsRefused(t *testing.T) {
	cases := []struct{ cmd, mount, flag string }{
		{"import", kv2Mount, "kv1"},
		{"import", kv1Mount, "kv2"},
		{"export", kv2Mount, "kv1"},
		{"delete", kv1Mount, "kv2"},
	}
	for _, c := range cases {
		t.Run(c.cmd+" "+c.flag, func(t *testing.T) {
			f, addr, token := startFakeVault(t, http.StatusOK, c.mount)
			args := []string{c.cmd, "secret/app", "-m", c.flag, "--address=" + addr, "--token-file=" + token}
			switch c.cmd {
			case "import":
				args = append(args, importFile(t, "A:\n  k: v\n"))
			case "delete":
				args = append(args, "--auto-approve")
			}
			_, err := runRoot(t, args...)
			if err == nil || !strings.Contains(err.Error(), "does not match mount secret/") {
				t.Fatalf("expected a mismatch error, got %v", err)
			}
			if w := f.writes(); len(w) != 0 {
				t.Fatalf("mismatch still wrote: %+v", w)
			}
		})
	}
}

func TestInvalidEngineTypeIsRefused(t *testing.T) {
	_, addr, token := startFakeVault(t, http.StatusOK, kv2Mount)
	_, err := runRoot(t, "export", "secret/app", "-m", "v2", "--address="+addr, "--token-file="+token)
	if err == nil || !strings.Contains(err.Error(), `invalid --engine-type "v2"`) {
		t.Fatalf("expected an invalid engine type error, got %v", err)
	}
}

func TestFailedMountLookupWritesNothing(t *testing.T) {
	// main treated a 404 as "KV v1 at an unknown mount" and went on.
	for _, status := range []int{http.StatusNotFound, http.StatusForbidden} {
		f, addr, token := startFakeVault(t, status, `{"errors":["permission denied"]}`)
		_, err := runRoot(t, "import", "secret/app", importFile(t, "A:\n  k: v\n"), "--address="+addr, "--token-file="+token)
		if err == nil || !strings.Contains(err.Error(), "unable to find the mount") {
			t.Fatalf("status %d: expected a lookup error, got %v", status, err)
		}
		if w := f.writes(); len(w) != 0 {
			t.Fatalf("status %d: wrote without knowing the mount: %+v", status, w)
		}
	}
}

func TestExportSingleSecret(t *testing.T) {
	_, addr, token := startFakeVault(t, http.StatusOK, kv2Mount)
	out := filepath.Join(t.TempDir(), "export.yaml")
	_, err := runRoot(t, "export", "secret/app/db", "--output", out, "--address="+addr, "--token-file="+token)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(data); got != "medusa_export: 2\nroot: app/db\nsecrets:\n  - path: app/db\n    data:\n      user: u\n" {
		t.Fatalf("unexpected export:\n%s", got)
	}
}

func TestExportNothingAtPath(t *testing.T) {
	_, addr, token := startFakeVault(t, http.StatusOK, kv2Mount)
	_, err := runRoot(t, "export", "secret/nothing", "--address="+addr, "--token-file="+token)
	if err == nil || !strings.Contains(err.Error(), "neither a folder nor a secret") {
		t.Fatalf("expected a not-found error, got %v", err)
	}
}
