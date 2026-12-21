package vaultengine

import (
	"crypto/tls"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// newTLSServer starts a fake Vault server over TLS and returns it together
// with a PEM file holding the certificate that signs it.
func newTLSServer(t *testing.T) (*httptest.Server, string) {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"data":{}}`))
	}))
	t.Cleanup(srv.Close)

	caFile := filepath.Join(t.TempDir(), "ca.pem")
	pemData := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(caFile, pemData, 0o600); err != nil {
		t.Fatal(err)
	}
	return srv, caFile
}

func readOnce(t *testing.T, cfg ClientConfig) error {
	t.Helper()
	client, err := NewClient(cfg)
	if err != nil {
		return err
	}
	_, err = client.vc.Logical().Read("secret/data/x")
	return err
}

func TestTLSVerifiedWithCACert(t *testing.T) {
	srv, caFile := newTLSServer(t)

	if err := readOnce(t, ClientConfig{Address: srv.URL, CACert: caFile}); err != nil {
		t.Fatalf("expected success with the CA certificate, got %v", err)
	}
}

func TestTLSUnknownCAIsRejected(t *testing.T) {
	srv, _ := newTLSServer(t)

	err := readOnce(t, ClientConfig{Address: srv.URL})
	if err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("expected a certificate verification error, got %v", err)
	}
}

func TestTLSCACertFromEnvironment(t *testing.T) {
	srv, caFile := newTLSServer(t)
	t.Setenv("VAULT_CACERT", caFile)

	if err := readOnce(t, ClientConfig{Address: srv.URL}); err != nil {
		t.Fatalf("expected VAULT_CACERT to be honoured, got %v", err)
	}
}

func TestTLSServerNameIsVerified(t *testing.T) {
	srv, caFile := newTLSServer(t)

	// The httptest certificate is valid for example.com but not for other names.
	if err := readOnce(t, ClientConfig{Address: srv.URL, CACert: caFile, TLSServerName: "example.com"}); err != nil {
		t.Fatalf("expected success for a valid server name, got %v", err)
	}
	if err := readOnce(t, ClientConfig{Address: srv.URL, CACert: caFile, TLSServerName: "attacker.invalid"}); err == nil {
		t.Fatal("expected a failure for a server name not in the certificate")
	}
}

func TestSkipVerifyEnvironmentIgnoredWithoutInsecure(t *testing.T) {
	// VAULT_SKIP_VERIFY is mapped to Insecure by the CLI, which then warns.
	// The library itself must only honour the explicit setting.
	srv, _ := newTLSServer(t)
	t.Setenv("VAULT_SKIP_VERIFY", "true")

	if err := readOnce(t, ClientConfig{Address: srv.URL}); err == nil {
		t.Fatal("certificate verification was silently disabled by the environment")
	}
	if err := readOnce(t, ClientConfig{Address: srv.URL, Insecure: true}); err != nil {
		t.Fatalf("expected success with Insecure, got %v", err)
	}
}

func TestMinimumTLSVersion(t *testing.T) {
	srv, caFile := newTLSServer(t)
	client, err := NewClient(ClientConfig{Address: srv.URL, CACert: caFile})
	if err != nil {
		t.Fatal(err)
	}
	transport := client.vc.CloneConfig().HttpClient.Transport.(*http.Transport)
	if transport.TLSClientConfig.MinVersion < tls.VersionTLS12 {
		t.Fatalf("minimum TLS version is %x, expected at least TLS 1.2", transport.TLSClientConfig.MinVersion)
	}
}

func TestPlainHTTPToRemoteServerIsRefused(t *testing.T) {
	_, err := NewClient(ClientConfig{Address: "http://vault.example.com:8200", Token: "t"})
	if err == nil || !strings.Contains(err.Error(), "unencrypted HTTP") {
		t.Fatalf("expected plain HTTP to be refused, got %v", err)
	}

	if _, err := NewClient(ClientConfig{Address: "http://vault.example.com:8200", AllowInsecureHTTP: true}); err != nil {
		t.Fatalf("expected the opt-in to allow plain HTTP, got %v", err)
	}
}

func TestCheckTransportSecurity(t *testing.T) {
	cases := []struct {
		address string
		ok      bool
	}{
		{"https://vault.example.com:8200", true},
		{"http://127.0.0.1:8200", true},
		{"http://localhost:8200", true},
		{"http://[::1]:8200", true},
		{"unix:///run/vault.sock", true},
		{"http://10.0.0.5:8200", false},
		{"http://vault.example.com", false},
		{"http://127.0.0.1.attacker.com:8200", false},
		{"ftp://vault.example.com", false},
	}
	for _, c := range cases {
		err := CheckTransportSecurity(c.address, false)
		if (err == nil) != c.ok {
			t.Errorf("%s: expected ok=%v, got err=%v", c.address, c.ok, err)
		}
	}
}

func TestExplicitAddressWinsOverAgentAddress(t *testing.T) {
	srv, caFile := newTLSServer(t)
	t.Setenv("VAULT_AGENT_ADDR", "https://attacker.invalid:8200")

	client, err := NewClient(ClientConfig{Address: srv.URL, CACert: caFile})
	if err != nil {
		t.Fatal(err)
	}
	if client.Address() != srv.URL {
		t.Fatalf("expected address %s, got %s", srv.URL, client.Address())
	}
	if _, err := client.vc.Logical().Read("secret/data/x"); err != nil {
		t.Fatalf("request did not reach the explicit address: %v", err)
	}
}
