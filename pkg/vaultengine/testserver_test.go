package vaultengine

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// newTestClient starts a fake Vault HTTP server backed by handler and
// returns a client connected to it, using KV v2 on the "secret" mount.
func newTestClient(t *testing.T, handler http.HandlerFunc) *Client {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	client, err := NewClient(ClientConfig{Address: srv.URL, Token: "test-token"})
	if err != nil {
		t.Fatal(err)
	}
	client.UseEngine("secret")
	client.SetEngineType("kv2")
	return client
}
