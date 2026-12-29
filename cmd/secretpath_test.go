package cmd

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

type fakeAnswer struct {
	status int
	body   string
}

const denied = `{"errors":["1 error occurred:\n\t* permission denied\n\n"]}`

// pathServer is a KV v2 mount "secret/" whose LIST and read answers are
// given per path below the mount. Anything else is a 404.
type pathServer struct {
	lists, reads map[string]fakeAnswer
	// metas answers KV v2 metadata reads; a readable secret without an
	// entry has default metadata.
	metas    map[string]fakeAnswer
	mu       sync.Mutex
	listed   []string
	requests int
}

func (p *pathServer) start(t *testing.T) (string, string) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		p.mu.Lock()
		p.requests++
		p.mu.Unlock()
		answer, ok := fakeAnswer{}, false
		switch {
		case strings.HasPrefix(r.URL.Path, "/v1/sys/internal/ui/mounts/"):
			answer, ok = fakeAnswer{200, kv2Mount}, true
		case r.URL.Query().Get("list") == "true":
			path := strings.TrimPrefix(strings.TrimPrefix(r.URL.Path, "/v1/secret/metadata"), "/")
			p.mu.Lock()
			p.listed = append(p.listed, path)
			p.mu.Unlock()
			answer, ok = p.lists[path]
		case strings.HasPrefix(r.URL.Path, "/v1/secret/metadata/"):
			path := strings.TrimPrefix(r.URL.Path, "/v1/secret/metadata/")
			if answer, ok = p.metas[path]; !ok {
				_, ok = p.reads[path]
				answer = fakeAnswer{200, `{"data":{"current_version":1,"max_versions":0,"cas_required":false,"delete_version_after":"0s","custom_metadata":null}}`}
			}
		default:
			answer, ok = p.reads[strings.TrimPrefix(r.URL.Path, "/v1/secret/data/")]
		}
		if !ok {
			answer = fakeAnswer{404, `{"errors":[]}`}
		}
		if answer.status == 0 {
			answer.status = 200
		}
		w.WriteHeader(answer.status)
		w.Write([]byte(answer.body))
	}))
	t.Cleanup(srv.Close)
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte("test-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	return srv.URL, tokenFile
}

func keys(k ...string) fakeAnswer {
	return fakeAnswer{200, `{"data":{"keys":["` + strings.Join(k, `","`) + `"]}}`}
}

func secret(data string) fakeAnswer {
	return fakeAnswer{200, `{"data":{"data":` + data + `,"metadata":{"deletion_time":"","destroyed":false}}}`}
}

// exportTo runs export with --output and returns what cobra printed (the
// warnings), the file content ("" if no file) and the error.
func exportTo(t *testing.T, p *pathServer, path string) (string, string, error) {
	t.Helper()
	addr, token := p.start(t)
	file := filepath.Join(t.TempDir(), "out.yaml")
	out, err := runRoot(t, "export", path, "--address="+addr, "--token-file="+token, "--output="+file)
	content, readErr := os.ReadFile(file)
	if readErr != nil {
		content = nil
	}
	return out, string(content), err
}

func TestExportPathThatIsSecretAndFolder(t *testing.T) {
	p := &pathServer{
		lists: map[string]fakeAnswer{"app/db": keys("child"), "app": keys("db", "db/")},
		reads: map[string]fakeAnswer{"app/db": secret(`{"k":"secret-1"}`), "app/db/child": secret(`{"c":"secret-2"}`)},
	}
	out, content, err := exportTo(t, p, "secret/app/db")
	if err != nil {
		t.Fatal(err)
	}
	if out != "" {
		t.Fatalf("unexpected warning: %q", out)
	}
	for _, want := range []string{
		"  - path: app/db\n    data:\n      k: secret-1\n",
		"  - path: app/db/child\n    data:\n      c: secret-2\n",
	} {
		if !strings.Contains(content, want) {
			t.Fatalf("export is\n%s\nwant it to contain\n%s", content, want)
		}
	}
}

func TestExportPathSecretKeepsMetadata(t *testing.T) {
	p := &pathServer{
		lists: map[string]fakeAnswer{"app/db": keys("child"), "app": keys("db", "db/")},
		reads: map[string]fakeAnswer{"app/db": secret(`{"k":"secret-1"}`), "app/db/child": secret(`{"c":"secret-2"}`)},
		metas: map[string]fakeAnswer{"app/db": {200, `{"data":{"current_version":3,"max_versions":5,"cas_required":false,"delete_version_after":"0s","custom_metadata":{"owner":"payments"}}}`}},
	}
	_, content, err := exportTo(t, p, "secret/app/db")
	if err != nil {
		t.Fatal(err)
	}
	want := "  - path: app/db\n    data:\n      k: secret-1\n    metadata:\n"
	if !strings.Contains(content, want) || !strings.Contains(content, "owner: payments") {
		t.Fatalf("export is\n%s\nwant the metadata of app/db", content)
	}
}

func TestExportPathParentNotListable(t *testing.T) {
	p := &pathServer{
		lists: map[string]fakeAnswer{"app/db": keys("child"), "app": {403, denied}},
		reads: map[string]fakeAnswer{"app/db": {403, denied}, "app/db/child": secret(`{"c":"secret-2"}`)},
	}
	out, content, err := exportTo(t, p, "secret/app/db")
	if err != nil {
		t.Fatal(err)
	}
	if want := "WARNING: cannot check whether secret/app/db is also a secret: no list permission on secret/app/, and reading it failed (HTTP 403: permission denied)\n"; out != want {
		t.Fatalf("warning is %q, want %q", out, want)
	}
	if !strings.Contains(content, "c: secret-2") {
		t.Fatalf("child missing from export:\n%s", content)
	}
}

func TestExportPathSecretUnreadable(t *testing.T) {
	p := &pathServer{
		lists: map[string]fakeAnswer{"app/db": keys("child"), "app": keys("db", "db/")},
		reads: map[string]fakeAnswer{"app/db": {403, denied}, "app/db/child": secret(`{"c":"secret-2"}`)},
	}
	_, content, err := exportTo(t, p, "secret/app/db")
	want := "nothing was exported: 1 path(s) could not be read:\n  secret/app/db: HTTP 403: permission denied"
	if err == nil || err.Error() != want {
		t.Fatalf("unexpected error: %v", err)
	}
	if content != "" {
		t.Fatal("an output file was written")
	}
}

// In the flat format a secret key named like an entry below it is no
// longer a collision: both are kept.
func TestExportPathSecretKeyLikeChild(t *testing.T) {
	p := &pathServer{
		lists: map[string]fakeAnswer{"app/db": keys("child"), "app": keys("db", "db/")},
		reads: map[string]fakeAnswer{"app/db": secret(`{"child":"secret-1"}`), "app/db/child": secret(`{"c":"secret-2"}`)},
	}
	_, content, err := exportTo(t, p, "secret/app/db")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"  - path: app/db\n    data:\n      child: secret-1\n",
		"  - path: app/db/child\n    data:\n      c: secret-2\n",
	} {
		if !strings.Contains(content, want) {
			t.Fatalf("export is\n%s\nwant it to contain\n%s", content, want)
		}
	}
}

func TestExportMountRootListsOnce(t *testing.T) {
	p := &pathServer{
		lists: map[string]fakeAnswer{"": keys("a")},
		reads: map[string]fakeAnswer{"a": secret(`{"k":"secret-1"}`)},
	}
	if _, _, err := exportTo(t, p, "secret"); err != nil {
		t.Fatal(err)
	}
	if len(p.listed) != 1 {
		t.Fatalf("expected one LIST of the mount root, got %q", p.listed)
	}
}

func TestExportSingleSecretWithoutListPermission(t *testing.T) {
	p := &pathServer{
		lists: map[string]fakeAnswer{"solo": {403, denied}},
		reads: map[string]fakeAnswer{"solo": secret(`{"k":"secret-1"}`)},
	}
	_, content, err := exportTo(t, p, "secret/solo")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(content, "  - path: solo\n    data:\n      k: secret-1\n") {
		t.Fatalf("unexpected export:\n%s", content)
	}
}

func TestExportNotListableNotReadable(t *testing.T) {
	p := &pathServer{lists: map[string]fakeAnswer{"solo": {403, denied}}}
	_, content, err := exportTo(t, p, "secret/solo")
	if err == nil || err.Error() != "secret/solo/: HTTP 403: permission denied" {
		t.Fatalf("unexpected error: %v", err)
	}
	if content != "" {
		t.Fatal("an output file was written")
	}
}

func TestExportEmptyMount(t *testing.T) {
	_, _, err := exportTo(t, &pathServer{}, "secret")
	if err == nil || err.Error() != "nothing to export: mount secret/ is empty" {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestExportNoPath(t *testing.T) {
	for _, path := range []string{"/", "", "//"} {
		p := &pathServer{}
		_, _, err := exportTo(t, p, path)
		if err == nil || err.Error() != "no path given" {
			t.Fatalf("%q: unexpected error: %v", path, err)
		}
		if p.requests != 0 {
			t.Fatalf("%q: %d requests sent before refusing", path, p.requests)
		}
	}
}
