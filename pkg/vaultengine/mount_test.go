package vaultengine

import (
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

// mountServer answers sys/internal/ui/mounts lookups with status and body,
// and counts every request.
func mountServer(t *testing.T, status int, body string) (*Client, *int32) {
	t.Helper()
	var count int32
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&count, 1)
		if !strings.HasPrefix(r.URL.Path, "/v1/sys/internal/ui/mounts/") {
			t.Errorf("unexpected request %s", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		w.Write([]byte(body))
	})
	return client, &count
}

func TestLookupMountDetectsKVVersion(t *testing.T) {
	cases := []struct {
		name, path, body string
		mount, version   string
		rest             string
	}{
		{"kv v2", "secret/app/db", `{"data":{"path":"secret/","type":"kv","options":{"version":"2"}}}`, "secret", KV2, "app/db/"},
		{"kv v1", "kv1/app", `{"data":{"path":"kv1/","type":"kv","options":{"version":"1"}}}`, "kv1", KV1, "app/"},
		{"kv without version is v1", "kv/app", `{"data":{"path":"kv/","type":"kv","options":{}}}`, "kv", KV1, "app/"},
		{"kv with null options is v1", "kv/app", `{"data":{"path":"kv/","type":"kv","options":null}}`, "kv", KV1, "app/"},
		{"legacy generic is v1", "old/app", `{"data":{"path":"old/","type":"generic"}}`, "old", KV1, "app/"},
		{"nested mount", "team/kv/app/cfg", `{"data":{"path":"team/kv/","type":"kv","options":{"version":"2"}}}`, "team/kv", KV2, "app/cfg/"},
		{"mount root", "secret", `{"data":{"path":"secret/","type":"kv","options":{"version":"2"}}}`, "secret", KV2, "/"},
		{"leading slash", "/secret/app", `{"data":{"path":"secret/","type":"kv","options":{"version":"2"}}}`, "secret", KV2, "app/"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			client, _ := mountServer(t, http.StatusOK, c.body)
			mount, rest, err := client.LookupMount(c.path)
			if err != nil {
				t.Fatal(err)
			}
			if mount.Path != c.mount || mount.Version != c.version || rest != c.rest {
				t.Fatalf("got mount %+v rest %q, want %s %s %q", mount, rest, c.mount, c.version, c.rest)
			}
		})
	}
}

func TestLookupMountNeverGuesses(t *testing.T) {
	cases := []struct {
		name, path, body string
		status           int
		want             string
	}{
		{"no access or no mount", "nosuch/a", `{"errors":["preflight capability check returned 403, please ensure client's policies grant access to path \"nosuch/a/\""]}`, http.StatusForbidden, "HTTP 403: preflight capability check returned 403"},
		{"not found", "secret/a", `{"errors":[]}`, http.StatusNotFound, "unable to find the mount"},
		{"not a kv engine", "transit/keys", `{"data":{"path":"transit/","type":"transit","options":{}}}`, http.StatusOK, `"transit" secrets engine, not a KV store`},
		{"unknown kv version", "secret/a", `{"data":{"path":"secret/","type":"kv","options":{"version":"3"}}}`, http.StatusOK, `unsupported KV version "3"`},
		{"mount outside the path", "secret/a", `{"data":{"path":"other/","type":"kv","options":{"version":"2"}}}`, http.StatusOK, `returned mount "other"`},
		{"mount is only a name prefix", "secretx/a", `{"data":{"path":"secret/","type":"kv","options":{"version":"2"}}}`, http.StatusOK, `returned mount "secret"`},
		{"no mount path", "secret/a", `{"data":{"type":"kv","options":{"version":"2"}}}`, http.StatusOK, `returned mount ""`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			client, _ := mountServer(t, c.status, c.body)
			mount, _, err := client.LookupMount(c.path)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("expected an error containing %q, got mount %+v, err %v", c.want, mount, err)
			}
		})
	}
}

func TestLookupMountRefusesTraversal(t *testing.T) {
	client, count := mountServer(t, http.StatusOK, `{"data":{"path":"secret/","type":"kv","options":{"version":"2"}}}`)
	if _, _, err := client.LookupMount("secret/../../sys/policy"); err == nil {
		t.Fatal("expected the path to be refused")
	}
	if n := atomic.LoadInt32(count); n != 0 {
		t.Fatalf("a refused path still sent %d request(s)", n)
	}
}

// singleSecretClient answers every LIST with 404 (not a folder) and every
// read with status and body.
func singleSecretClient(t *testing.T, status int, body string) *Client {
	t.Helper()
	return newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("list") == "true" {
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte(`{"errors":[]}`))
			return
		}
		w.WriteHeader(status)
		w.Write([]byte(body))
	})
}

func TestExportSingleSecretKeepsFullPath(t *testing.T) {
	for path, want := range map[string]string{"app/db/creds/": "app/db/creds", "top": "top"} {
		client := singleSecretClient(t, http.StatusOK, `{"data":{"data":{"k":"v"},"metadata":{"deletion_time":"","destroyed":false}}}`)
		doc, err := client.Export(path)
		if err != nil {
			t.Fatal(err)
		}
		if len(doc.Secrets) != 1 || doc.Secrets[0].Path != want || doc.Secrets[0].Data["k"] != "v" {
			t.Fatalf("%s: unexpected export %+v", path, doc)
		}
	}
}

func TestExportSingleDeletedSecretIsSkipped(t *testing.T) {
	client := singleSecretClient(t, http.StatusNotFound, `{"data":{"data":null,"metadata":{"deletion_time":"2026-01-01T00:00:00Z","destroyed":false}}}`)
	doc, err := client.Export("app/db/")
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Secrets) != 0 || len(doc.Skipped) != 1 || doc.Skipped[0].Path != "app/db" || doc.Skipped[0].Reason != SkipDeleted {
		t.Fatalf("unexpected export %+v", doc)
	}
}

func TestExportSingleSecretErrors(t *testing.T) {
	cases := []struct {
		name, body string
		status     int
		want       string
	}{
		{"missing", `{"errors":[]}`, http.StatusNotFound, "neither a folder nor a secret"},
		{"denied", `{"errors":["permission denied"]}`, http.StatusForbidden, "secret/app/db: HTTP 403: permission denied"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			client := singleSecretClient(t, c.status, c.body)
			if _, err := client.Export("app/db/"); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("expected %q, got %v", c.want, err)
			}
		})
	}
}

func TestExportEmptyMount(t *testing.T) {
	client := singleSecretClient(t, http.StatusNotFound, `{"errors":[]}`)
	if _, err := client.Export("/"); err == nil || !strings.Contains(err.Error(), "nothing to export: mount secret/ is empty") {
		t.Fatalf("expected an empty-mount error, got %v", err)
	}
}

func TestListWithoutKeysIsAnError(t *testing.T) {
	// A LIST answer without "keys" used to panic on a type assertion.
	client := newTestClient(t, kv2Response(http.StatusOK, `{"data":{"something":"else"}}`))
	if _, err := client.Export("app/"); err == nil || !strings.Contains(err.Error(), "no list of keys") {
		t.Fatalf("expected an error, got %v", err)
	}
}
