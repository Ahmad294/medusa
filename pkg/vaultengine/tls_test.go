package vaultengine

import (
	"crypto/tls"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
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
		proxy   string
		allow   bool
		ok      bool
	}{
		{"https://vault.example.com:8200", "", false, true},
		{"http://127.0.0.1:8200", "", false, true},
		{"http://localhost:8200", "", false, true},
		{"http://[::1]:8200", "", false, true},
		{"unix:///run/vault.sock", "", false, true},
		{"http://10.0.0.5:8200", "", false, false},
		{"http://vault.example.com", "", false, false},
		{"http://127.0.0.1.attacker.com:8200", "", false, false},
		{"ftp://vault.example.com", "", false, false},
		{"http://vault.example.com", "", true, true},

		// Loopback target through a remote proxy leaves the machine.
		{"http://127.0.0.1:8200", "http://proxy.example.com:3128", false, false},
		{"http://localhost:8200", "http://10.0.0.9:3128", false, false},
		{"http://127.0.0.1:8200", "https://proxy.example.com:3128", false, false},
		{"http://127.0.0.1:8200", "socks5://proxy.example.com:1080", false, false},
		{"http://127.0.0.1:8200", "http://127.0.0.1.attacker.com:3128", false, false},
		{"http://127.0.0.1:8200", "http://proxy.example.com:3128", true, true},
		// Loopback target through a loopback proxy stays on the machine.
		{"http://127.0.0.1:8200", "http://127.0.0.1:3128", false, true},
		{"http://localhost:8200", "http://localhost:3128", false, true},
		{"http://127.0.0.1:8200", "http://[::1]:3128", false, true},
		// A remote target is refused whatever the proxy.
		{"http://vault.example.com", "http://127.0.0.1:3128", false, false},
		{"http://vault.example.com", "http://proxy.example.com:3128", false, false},
		// https through any proxy is tunnelled and verified end to end.
		{"https://vault.example.com:8200", "http://proxy.example.com:3128", false, true},
		{"https://127.0.0.1:8200", "http://proxy.example.com:3128", false, true},
	}
	for _, c := range cases {
		var proxy *url.URL
		if c.proxy != "" {
			var err error
			if proxy, err = url.Parse(c.proxy); err != nil {
				t.Fatal(err)
			}
		}
		err := CheckTransportSecurity(c.address, proxy, c.allow)
		if (err == nil) != c.ok {
			t.Errorf("%s via %q (allow=%v): expected ok=%v, got err=%v", c.address, c.proxy, c.allow, c.ok, err)
		}
		if err != nil && proxy != nil && IsRemoteProxy(proxy) && !strings.Contains(err.Error(), proxy.Host) {
			t.Errorf("%s via %s: error does not name the proxy: %v", c.address, c.proxy, err)
		}
	}
}

// vaultProxyVars are the Vault-specific proxy variables, which, unlike
// HTTP_PROXY, also apply to loopback addresses.
var vaultProxyVars = []string{"VAULT_PROXY_ADDR", "VAULT_HTTP_PROXY"}

// clearProxyEnv makes sure only the proxy variable a test sets is in effect.
func clearProxyEnv(t *testing.T) {
	t.Helper()
	for _, v := range vaultProxyVars {
		t.Setenv(v, "")
	}
}

func TestVaultProxyToRemoteHostIsRefusedForLoopbackHTTP(t *testing.T) {
	for _, env := range vaultProxyVars {
		t.Run(env, func(t *testing.T) {
			clearProxyEnv(t)
			// proxy.invalid never resolves: if NewClient tried to connect,
			// the error would be a DNS failure, not the refusal.
			t.Setenv(env, "http://user:proxypass@proxy.invalid:3128")

			client, err := NewClient(ClientConfig{Address: "http://127.0.0.1:1", Token: "s.secrettoken"})
			if err == nil {
				t.Fatalf("expected plain HTTP through a remote proxy to be refused, got client for %s", client.Address())
			}
			if !strings.Contains(err.Error(), "through proxy proxy.invalid:3128") {
				t.Fatalf("expected the refusal to name the proxy, got %v", err)
			}
			for _, secret := range []string{"proxypass", "s.secrettoken"} {
				if strings.Contains(err.Error(), secret) {
					t.Fatalf("error leaks %q: %v", secret, err)
				}
			}
		})
	}
}

func TestVaultProxyToRemoteHostAllowedWithOptIn(t *testing.T) {
	for _, env := range vaultProxyVars {
		t.Run(env, func(t *testing.T) {
			clearProxyEnv(t)
			t.Setenv(env, "http://proxy.invalid:3128")

			client, err := NewClient(ClientConfig{Address: "http://127.0.0.1:1", AllowInsecureHTTP: true})
			if err != nil {
				t.Fatalf("expected --allow-insecure-http to permit the proxy, got %v", err)
			}
			if p := client.Proxy(); p == nil || p.Host != "proxy.invalid:3128" {
				t.Fatalf("expected the client to report the proxy, got %v", p)
			}
		})
	}
}

func TestVaultProxyOnLoopbackIsAllowed(t *testing.T) {
	var mu sync.Mutex
	var proxied []string
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		proxied = append(proxied, r.URL.Host)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"data":{}}`))
	}))
	t.Cleanup(proxy.Close)
	clearProxyEnv(t)
	t.Setenv("VAULT_PROXY_ADDR", proxy.URL)

	// Nothing listens on port 1: the read only succeeds through the proxy.
	client, err := NewClient(ClientConfig{Address: "http://127.0.0.1:1", Token: "t"})
	if err != nil {
		t.Fatalf("expected a loopback proxy to be allowed, got %v", err)
	}
	if _, err := client.vc.Logical().Read("secret/data/x"); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(proxied) != 1 || proxied[0] != "127.0.0.1:1" {
		t.Fatalf("expected one request for 127.0.0.1:1 through the proxy, got %v", proxied)
	}
}

func TestVaultProxyToRemoteHostAllowedForHTTPS(t *testing.T) {
	clearProxyEnv(t)
	t.Setenv("VAULT_PROXY_ADDR", "http://proxy.invalid:3128")

	client, err := NewClient(ClientConfig{Address: "https://vault.example.com:8200"})
	if err != nil {
		t.Fatalf("expected https through a proxy to be allowed, got %v", err)
	}
	if p := client.Proxy(); p == nil || p.Host != "proxy.invalid:3128" {
		t.Fatalf("expected the client to report the proxy, got %v", p)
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
