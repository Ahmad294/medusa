package vaultengine

import (
	"bytes"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/hashicorp/vault/api"
)

const deniedBody = `{"errors":["1 error occurred:\n\t* permission denied\n\n"]}`

// folderPathClient serves secret/app, which is a secret and the folder of
// app/x. parent is the answer to listing the mount root, read the answer to
// reading app itself.
func folderPathClient(t *testing.T, parentStatus, readStatus int) *Client {
	t.Helper()
	return newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		list := r.URL.Query().Get("list") == "true"
		switch {
		case list && r.URL.Path == "/v1/secret/metadata/app":
			w.Write([]byte(`{"data":{"keys":["x"]}}`))
		case list && (r.URL.Path == "/v1/secret/metadata" || r.URL.Path == "/v1/secret/metadata/"):
			w.WriteHeader(parentStatus)
			if parentStatus == http.StatusOK {
				w.Write([]byte(`{"data":{"keys":["app","app/"]}}`))
			} else {
				w.Write([]byte(deniedBody))
			}
		case !list && r.URL.Path == "/v1/secret/metadata/app":
			w.Write([]byte(`{"data":{"current_version":1,"max_versions":0,"cas_required":false,"delete_version_after":"0s","custom_metadata":{"owner":"dummy-team"}}}`))
		case !list && strings.HasPrefix(r.URL.Path, "/v1/secret/metadata/"):
			w.Write([]byte(`{"data":{"current_version":1,"max_versions":0,"cas_required":false,"delete_version_after":"0s","custom_metadata":null}}`))
		case r.URL.Path == "/v1/secret/data/app/x":
			w.Write([]byte(`{"data":{"data":{"c":"dummy-child"},"metadata":{"deletion_time":"","destroyed":false}}}`))
		case r.URL.Path == "/v1/secret/data/app":
			w.WriteHeader(readStatus)
			switch readStatus {
			case http.StatusOK:
				w.Write([]byte(`{"data":{"data":{"k":"dummy-parent"},"metadata":{"deletion_time":"","destroyed":false}}}`))
			case http.StatusNotFound:
				w.Write([]byte(`{"errors":[]}`))
			default:
				w.Write([]byte(deniedBody))
			}
		default:
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte(`{"errors":[]}`))
		}
	})
}

// exportPaths returns the exported paths (a secret with metadata is marked
// with "+md") and the warnings.
func exportPaths(t *testing.T, client *Client) ([]string, string) {
	t.Helper()
	var warnings bytes.Buffer
	client.SetWarningWriter(&warnings)
	doc, err := client.Export("app/")
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, s := range doc.Secrets {
		if s.Metadata != nil {
			s.Path += "+md"
		}
		paths = append(paths, s.Path)
	}
	return paths, warnings.String()
}

func TestExportKeepsSecretAtFolderPath(t *testing.T) {
	paths, warnings := exportPaths(t, folderPathClient(t, http.StatusOK, http.StatusOK))
	if strings.Join(paths, ",") != "app+md,app/x" || warnings != "" {
		t.Fatalf("got %q, warnings %q", paths, warnings)
	}
}

func TestExportSecretAtFolderPathWithoutParentListing(t *testing.T) {
	t.Run("readable", func(t *testing.T) {
		paths, warnings := exportPaths(t, folderPathClient(t, http.StatusForbidden, http.StatusOK))
		if strings.Join(paths, ",") != "app+md,app/x" || warnings != "" {
			t.Fatalf("got %q, warnings %q", paths, warnings)
		}
	})
	t.Run("nothing there", func(t *testing.T) {
		paths, warnings := exportPaths(t, folderPathClient(t, http.StatusForbidden, http.StatusNotFound))
		if strings.Join(paths, ",") != "app/x" || warnings != "" {
			t.Fatalf("got %q, warnings %q", paths, warnings)
		}
	})
	t.Run("not readable", func(t *testing.T) {
		paths, warnings := exportPaths(t, folderPathClient(t, http.StatusForbidden, http.StatusForbidden))
		want := "WARNING: cannot check whether secret/app is also a secret: no list permission on secret/, and reading it failed (HTTP 403: permission denied)\n"
		if strings.Join(paths, ",") != "app/x" || warnings != want {
			t.Fatalf("got %q, warnings %q", paths, warnings)
		}
	})
}

func TestExportKeepsEmptySecret(t *testing.T) {
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Query().Get("list") == "true" && r.URL.Path == "/v1/secret/metadata/app":
			w.Write([]byte(`{"data":{"keys":["empty"]}}`))
		case r.URL.Path == "/v1/secret/metadata/app/empty":
			w.Write([]byte(`{"data":{"current_version":1,"max_versions":0,"cas_required":false,"delete_version_after":"0s","custom_metadata":null}}`))
		case r.URL.Path == "/v1/secret/data/app/empty":
			w.Write([]byte(`{"data":{"data":{},"metadata":{"deletion_time":"","destroyed":false}}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte(`{"errors":[]}`))
		}
	})
	doc, err := client.Export("app/")
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Secrets) != 1 || doc.Secrets[0].Path != "app/empty" || doc.Secrets[0].Data == nil || len(doc.Secrets[0].Data) != 0 {
		t.Fatalf("empty secret not kept: %+v", doc.Secrets)
	}
}

func TestDescribeErrorWithholdsNumbers(t *testing.T) {
	const msg = "json: cannot unmarshal number 1e400 into Go value of type float64"
	for name, err := range map[string]error{
		"response": &api.ResponseError{StatusCode: 400, Errors: []string{msg}},
		"plain":    errors.New(msg),
	} {
		got := describeError(err)
		if !strings.Contains(got, "number <withheld> into") || strings.Contains(got, "1e400") {
			t.Fatalf("%s: %q", name, got)
		}
	}
}
