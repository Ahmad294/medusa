package vaultengine

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestKubernetesLoginTokenIsRevokedOnClose(t *testing.T) {
	var mu sync.Mutex
	var revokedWith string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/auth/kubernetes/login":
			w.Write([]byte(`{"auth":{"client_token":"login-token","lease_duration":60}}`))
		case "/v1/auth/token/revoke-self":
			mu.Lock()
			revokedWith = r.Header.Get("X-Vault-Token")
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	jwt := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(jwt, []byte("service-account-jwt"), 0o600); err != nil {
		t.Fatal(err)
	}

	client, err := NewClient(ClientConfig{
		Address:             srv.URL,
		Kubernetes:          true,
		Role:                "medusa",
		kubernetesTokenPath: jwt,
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	if revokedWith != "login-token" {
		t.Fatalf("expected the login token to be revoked, revoke-self called with %q", revokedWith)
	}

	// A second Close must not revoke again.
	revokedWith = ""
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	if revokedWith != "" {
		t.Fatal("token revoked twice")
	}
}

func TestUserTokenIsNotRevokedOnClose(t *testing.T) {
	called := false
	client := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		called = true
	})

	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	if called {
		t.Fatal("Close contacted Vault for a user-supplied token")
	}
}
