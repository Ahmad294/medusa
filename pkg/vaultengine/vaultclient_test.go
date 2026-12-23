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
			w.Write([]byte(`{"auth":{"client_token":"login-token","accessor":"login-accessor","lease_duration":60}}`))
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

func TestBatchTokenIsNotRevokedOnClose(t *testing.T) {
	var mu sync.Mutex
	revokeCalls := 0

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/auth/kubernetes/login":
			// Vault returns an empty accessor for batch tokens.
			w.Write([]byte(`{"auth":{"client_token":"batch-token","accessor":"","lease_duration":60}}`))
		case "/v1/auth/token/revoke-self":
			mu.Lock()
			revokeCalls++
			mu.Unlock()
			w.WriteHeader(http.StatusBadRequest)
			w.Write([]byte(`{"errors":["batch tokens cannot be revoked"]}`))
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
	if !client.BatchToken() {
		t.Fatal("expected an empty accessor to be reported as a batch token")
	}
	if err := client.Close(); err != nil {
		t.Fatalf("Close returned %v for a batch token", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if revokeCalls != 0 {
		t.Fatalf("revoke-self called %d times for a batch token", revokeCalls)
	}
}
