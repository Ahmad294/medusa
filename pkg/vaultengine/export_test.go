package vaultengine

import (
	"errors"
	"net/http"
	"strings"
	"testing"
)

// newPartlyDeniedClient serves a mount where folder "a" holds a readable
// secret, two secrets the token may not read, and a subfolder it may not
// list.
func newPartlyDeniedClient(t *testing.T) *Client {
	t.Helper()
	const denied = `{"errors":["1 error occurred:\n\t* permission denied\n\n"]}`
	return newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		list := r.URL.Query().Get("list") == "true"
		switch {
		case list && r.URL.Path == "/v1/secret/metadata/a":
			w.Write([]byte(`{"data":{"keys":["no1","no2","ok","sub/"]}}`))
		case list && r.URL.Path == "/v1/secret/metadata/a/sub":
			w.WriteHeader(http.StatusForbidden)
			w.Write([]byte(denied))
		case r.URL.Path == "/v1/secret/data/a/ok":
			w.Write([]byte(`{"data":{"data":{"k":"readable-value"},"metadata":{"deletion_time":"","destroyed":false}}}`))
		case r.URL.Path == "/v1/secret/metadata/a/ok":
			w.Write([]byte(`{"data":{"current_version":1,"max_versions":0,"cas_required":false,"delete_version_after":"0s","custom_metadata":null}}`))
		default:
			w.WriteHeader(http.StatusForbidden)
			w.Write([]byte(denied))
		}
	})
}

func TestExportListsEveryUnreadablePath(t *testing.T) {
	client := newPartlyDeniedClient(t)

	doc, err := client.Export("a/")
	if doc != nil {
		t.Fatalf("a failed export must not return data, got %+v", doc)
	}
	var readErrs ReadErrors
	if !errors.As(err, &readErrs) {
		t.Fatalf("expected ReadErrors, got %v", err)
	}
	var paths []string
	for _, r := range readErrs {
		paths = append(paths, r.Path)
	}
	want := []string{"secret/a/no1", "secret/a/no2", "secret/a/sub/"}
	if strings.Join(paths, ",") != strings.Join(want, ",") {
		t.Fatalf("unreadable paths: got %v, want %v", paths, want)
	}
	msg := err.Error()
	for _, w := range append(want, "3 path(s)", "HTTP 403: permission denied") {
		if !strings.Contains(msg, w) {
			t.Fatalf("error does not contain %q:\n%s", w, msg)
		}
	}
	if strings.Contains(msg, "readable-value") {
		t.Fatalf("error leaks a secret value:\n%s", msg)
	}
}

func TestExportStillRefusesMaliciousKeyWhenReadsFail(t *testing.T) {
	// A refused key stops the export at once, even after collected read
	// errors: it is a hostile server, not a permission problem.
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("list") == "true" {
			w.Write([]byte(`{"data":{"keys":["denied","../"]}}`))
			return
		}
		w.WriteHeader(http.StatusForbidden)
		w.Write([]byte(`{"errors":["permission denied"]}`))
	})

	_, err := client.Export("a/")
	if err == nil || !strings.Contains(err.Error(), "refusing key") {
		t.Fatalf("expected the malicious key to be refused, got %v", err)
	}
}
