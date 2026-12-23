package cmd

import (
	"bytes"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

// newTokenTestCmd returns a command with the token flags and captured stderr.
func newTokenTestCmd(t *testing.T, args ...string) (*cobra.Command, *bytes.Buffer) {
	t.Helper()
	viper.Reset()
	viper.AutomaticEnv()
	t.Cleanup(viper.Reset)
	// Start without a token in the environment (CI sets VAULT_TOKEN), so
	// each test sees only the token sources it sets up itself.
	t.Setenv("VAULT_TOKEN", "")

	cmd := &cobra.Command{Use: "test"}
	cmd.Flags().String("token", "", "")
	cmd.Flags().String("token-file", "", "")
	if err := cmd.Flags().Parse(args); err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd.SetErr(&stderr)
	return cmd, &stderr
}

func writeFile(t *testing.T, content string, perm os.FileMode) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte(content), perm); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, perm); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestTokenFlagWarns(t *testing.T) {
	cmd, stderr := newTokenTestCmd(t, "--token=s.flagtoken")

	if err := resolveToken(cmd); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stderr.String(), "process list") {
		t.Fatalf("expected a warning about --token, got %q", stderr.String())
	}
	if strings.Contains(stderr.String(), "s.flagtoken") {
		t.Fatal("warning prints the token")
	}
}

func TestTokenFileIsReadAndTrimmed(t *testing.T) {
	path := writeFile(t, "  s.filetoken\n", 0o600)
	cmd, stderr := newTokenTestCmd(t, "--token-file="+path)

	if err := resolveToken(cmd); err != nil {
		t.Fatal(err)
	}
	token, _ := cmd.Flags().GetString("token")
	if token != "s.filetoken" {
		t.Fatalf("unexpected token %q", token)
	}
	if stderr.Len() != 0 {
		t.Fatalf("unexpected warning %q", stderr.String())
	}
}

func TestTokenAndTokenFileAreExclusive(t *testing.T) {
	path := writeFile(t, "s.filetoken", 0o600)
	cmd, _ := newTokenTestCmd(t, "--token=s.flagtoken", "--token-file="+path)

	if err := resolveToken(cmd); err == nil {
		t.Fatal("expected an error when both --token and --token-file are given")
	}
}

func TestEmptyTokenFileIsRejected(t *testing.T) {
	path := writeFile(t, " \n", 0o600)
	cmd, _ := newTokenTestCmd(t, "--token-file="+path)

	if err := resolveToken(cmd); err == nil {
		t.Fatal("expected an error for an empty token file")
	}
}

func TestOversizedTokenFileIsRejected(t *testing.T) {
	path := writeFile(t, strings.Repeat("a", maxTokenFileSize+1), 0o600)
	cmd, _ := newTokenTestCmd(t, "--token-file="+path)

	if err := resolveToken(cmd); err == nil {
		t.Fatal("expected an error for an oversized token file")
	}
}

func TestWorldReadableTokenFileWarns(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permission bits are not enforced on Windows")
	}
	path := writeFile(t, "s.filetoken", 0o644)
	cmd, stderr := newTokenTestCmd(t, "--token-file="+path)

	if err := resolveToken(cmd); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stderr.String(), "accessible by other users") {
		t.Fatalf("expected a permissions warning, got %q", stderr.String())
	}
}

func TestWorldReadableConfigWithTokenWarns(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permission bits are not enforced on Windows")
	}
	cmd, stderr := newTokenTestCmd(t)
	config := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(config, []byte("VAULT_TOKEN: s.configtoken\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	os.Chmod(config, 0o644)
	viper.SetConfigFile(config)
	if err := viper.ReadInConfig(); err != nil {
		t.Fatal(err)
	}

	if err := resolveToken(cmd); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stderr.String(), "contains a Vault token") {
		t.Fatalf("expected a config permissions warning, got %q", stderr.String())
	}
	token, _ := cmd.Flags().GetString("token")
	if token != "s.configtoken" {
		t.Fatalf("unexpected token %q", token)
	}
}

func TestTokenFileTakesPrecedenceOverEnvironment(t *testing.T) {
	path := writeFile(t, "s.filetoken", 0o600)
	cmd, _ := newTokenTestCmd(t, "--token-file="+path)
	t.Setenv("VAULT_TOKEN", "s.envtoken")

	if err := resolveToken(cmd); err != nil {
		t.Fatal(err)
	}
	token, _ := cmd.Flags().GetString("token")
	if token != "s.filetoken" {
		t.Fatalf("expected the --token-file token to win over VAULT_TOKEN, got %q", token)
	}
}

func TestWorldReadableConfigWithLowercaseTokenWarns(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permission bits are not enforced on Windows")
	}
	cmd, stderr := newTokenTestCmd(t)
	config := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(config, []byte("vault_token: s.configtoken\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(config, 0o644); err != nil {
		t.Fatal(err)
	}
	viper.SetConfigFile(config)
	if err := viper.ReadInConfig(); err != nil {
		t.Fatal(err)
	}

	if err := resolveToken(cmd); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stderr.String(), "contains a Vault token") {
		t.Fatalf("expected a config permissions warning, got %q", stderr.String())
	}
	if strings.Contains(stderr.String(), "s.configtoken") {
		t.Fatal("warning prints the token")
	}
	token, _ := cmd.Flags().GetString("token")
	if token != "s.configtoken" {
		t.Fatalf("unexpected token %q", token)
	}
}

// countingCloser stands in for a logged-in client. Token revocation itself is
// tested in pkg/vaultengine (TestKubernetesLoginTokenIsRevokedOnClose).
type countingCloser struct {
	mu    sync.Mutex
	calls int
}

func (c *countingCloser) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls++
	return nil
}

func (c *countingCloser) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calls
}

func TestCleanupClosesActiveClientOnce(t *testing.T) {
	t.Cleanup(func() { registerClient(nil) })
	closer := &countingCloser{}
	registerClient(closer)

	Cleanup()
	if n := closer.count(); n != 1 {
		t.Fatalf("expected Close once, got %d", n)
	}
	Cleanup()
	if n := closer.count(); n != 1 {
		t.Fatalf("second Cleanup closed again: %d calls", n)
	}
}

func TestNewVaultClientRegistersForCleanup(t *testing.T) {
	t.Cleanup(func() { registerClient(nil) })
	cmd := &cobra.Command{Use: "test"}
	cmd.Flags().String("address", "http://127.0.0.1:8200", "")
	cmd.Flags().String("token", "s.usertoken", "")

	client, err := newVaultClient(cmd)
	if err != nil {
		t.Fatal(err)
	}
	activeClient.Lock()
	registered := activeClient.client
	activeClient.Unlock()
	if registered != client {
		t.Fatal("newVaultClient did not register the client for Cleanup")
	}

	closeVaultClient(cmd, client)
	activeClient.Lock()
	registered = activeClient.client
	activeClient.Unlock()
	if registered != nil {
		t.Fatal("closeVaultClient did not unregister the client")
	}
}

func TestPlainHTTPWarning(t *testing.T) {
	if w := plainHTTPWarning("http://vault.example.com:8200", nil); !strings.Contains(w, "unencrypted HTTP") {
		t.Fatalf("expected a warning for remote plain HTTP, got %q", w)
	}
	for _, addr := range []string{"https://vault.example.com", "http://127.0.0.1:8200", "http://localhost:8200"} {
		if w := plainHTTPWarning(addr, nil); w != "" {
			t.Fatalf("unexpected warning for %s: %q", addr, w)
		}
	}

	remote, _ := url.Parse("http://user:proxypass@proxy.example.com:3128")
	w := plainHTTPWarning("http://127.0.0.1:8200", remote)
	if !strings.Contains(w, "through proxy proxy.example.com:3128") {
		t.Fatalf("expected a warning for plain HTTP through a remote proxy, got %q", w)
	}
	if strings.Contains(w, "proxypass") {
		t.Fatalf("warning leaks the proxy password: %q", w)
	}
	local, _ := url.Parse("http://127.0.0.1:3128")
	if w := plainHTTPWarning("http://127.0.0.1:8200", local); w != "" {
		t.Fatalf("unexpected warning for a loopback proxy: %q", w)
	}
	if w := plainHTTPWarning("https://vault.example.com", remote); w != "" {
		t.Fatalf("unexpected warning for https through a proxy: %q", w)
	}
}

func TestPlainHTTPThroughRemoteProxyWarns(t *testing.T) {
	t.Cleanup(func() { registerClient(nil) })
	t.Setenv("VAULT_HTTP_PROXY", "")
	t.Setenv("VAULT_PROXY_ADDR", "http://user:proxypass@proxy.invalid:3128")

	cmd := &cobra.Command{Use: "test"}
	cmd.Flags().String("address", "http://127.0.0.1:8200", "")
	cmd.Flags().String("token", "s.secrettoken", "")
	cmd.Flags().Bool("allow-insecure-http", true, "")
	var stderr bytes.Buffer
	cmd.SetErr(&stderr)

	client, err := newVaultClient(cmd)
	if err != nil {
		t.Fatal(err)
	}
	defer closeVaultClient(cmd, client)
	if !strings.Contains(stderr.String(), "through proxy proxy.invalid:3128 over unencrypted HTTP") {
		t.Fatalf("expected a plain-HTTP proxy warning, got %q", stderr.String())
	}
	for _, secret := range []string{"proxypass", "s.secrettoken"} {
		if strings.Contains(stderr.String(), secret) {
			t.Fatalf("warning leaks %q: %q", secret, stderr.String())
		}
	}
}

func TestInsecureWarnsFromFlagAndEnvironment(t *testing.T) {
	for _, viaEnv := range []bool{false, true} {
		viper.Reset()
		viper.AutomaticEnv()
		t.Cleanup(viper.Reset)

		cmd := &cobra.Command{Use: "test", RunE: func(*cobra.Command, []string) error { return nil }}
		cmd.Flags().AddFlagSet(rootCmd.PersistentFlags())
		args := []string{"--address=https://127.0.0.1:8200"}
		if viaEnv {
			t.Setenv("VAULT_SKIP_VERIFY", "true")
		} else {
			args = append(args, "--insecure")
		}
		if err := cmd.Flags().Parse(args); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cmd.Flags().Set("insecure", "false") })
		var stderr bytes.Buffer
		cmd.SetErr(&stderr)

		if err := rootCmd.PersistentPreRunE(cmd, nil); err != nil {
			t.Fatal(err)
		}
		if _, err := newVaultClient(cmd); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(stderr.String(), "TLS certificate verification is disabled") {
			t.Fatalf("viaEnv=%v: expected an insecure warning, got %q", viaEnv, stderr.String())
		}
	}
}

func TestTLSSettingsFromConfigFile(t *testing.T) {
	viper.Reset()
	t.Cleanup(viper.Reset)
	config := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(config, []byte("VAULT_CACERT: /etc/medusa/ca.pem\nVAULT_TLS_SERVER_NAME: vault.internal\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	viper.SetConfigFile(config)
	if err := viper.ReadInConfig(); err != nil {
		t.Fatal(err)
	}

	cmd := &cobra.Command{Use: "test"}
	cmd.Flags().AddFlagSet(rootCmd.PersistentFlags())
	t.Cleanup(func() {
		for _, flag := range tlsConfigKeys {
			f := cmd.Flags().Lookup(flag)
			f.Value.Set("")
			f.Changed = false
		}
	})
	cmd.SetErr(&bytes.Buffer{})

	if err := rootCmd.PersistentPreRunE(cmd, nil); err != nil {
		t.Fatal(err)
	}
	if v, _ := cmd.Flags().GetString("ca-cert"); v != "/etc/medusa/ca.pem" {
		t.Fatalf("ca-cert not taken from config file: %q", v)
	}
	if v, _ := cmd.Flags().GetString("tls-server-name"); v != "vault.internal" {
		t.Fatalf("tls-server-name not taken from config file: %q", v)
	}
}
