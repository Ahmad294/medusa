package cmd

import (
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"runtime"
	"strings"
	"sync"

	"github.com/jonasvinther/medusa/pkg/vaultengine"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

// maxTokenFileSize bounds how much is read from --token-file. Vault tokens
// are well under 1 KiB; anything bigger is the wrong file.
const maxTokenFileSize = 64 * 1024

// warn prints a security warning to stderr, keeping stdout clean for data.
func warn(cmd *cobra.Command, format string, args ...interface{}) {
	fmt.Fprintf(cmd.ErrOrStderr(), "WARNING: "+format+"\n", args...)
}

// resolveToken decides where the Vault token comes from, in this order:
//  1. --token (works, but warns: visible in the process list and shell history)
//  2. --token-file
//  3. VAULT_TOKEN from the environment or the Medusa config file
//
// The chosen token is stored in the "token" flag for the commands to use.
func resolveToken(cmd *cobra.Command) error {
	flags := cmd.Flags()
	tokenFile, _ := flags.GetString("token-file")

	// A token stored in the config file is exposed if the file is readable
	// by other users, whichever source ends up being used.
	if path := viper.ConfigFileUsed(); path != "" && viper.InConfig("vault_token") {
		if loose, err := isAccessibleByOthers(path); err == nil && loose {
			warn(cmd, "config file %s contains a Vault token and is accessible by other users. Restrict it with: chmod 600 %s", path, path)
		}
	}

	if flags.Changed("token") {
		if tokenFile != "" {
			return errors.New("--token and --token-file cannot be used together")
		}
		warn(cmd, "--token exposes the Vault token in the process list and shell history. Use --token-file or the VAULT_TOKEN environment variable instead.")
		return nil
	}

	if tokenFile != "" {
		token, err := readTokenFile(cmd, tokenFile)
		if err != nil {
			return err
		}
		return flags.Set("token", token)
	}

	if viper.IsSet("VAULT_TOKEN") {
		return flags.Set("token", viper.GetString("VAULT_TOKEN"))
	}

	return nil
}

// readTokenFile reads a Vault token from path, ignoring surrounding whitespace.
func readTokenFile(cmd *cobra.Command, path string) (string, error) {
	f, err := os.Open(path) // #nosec G304 -- token file path is chosen by the operator on the command line
	if err != nil {
		return "", fmt.Errorf("unable to open token file: %w", err)
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxTokenFileSize+1))
	if err != nil {
		return "", fmt.Errorf("unable to read token file: %w", err)
	}
	if len(data) > maxTokenFileSize {
		return "", fmt.Errorf("token file %s is larger than %d bytes", path, maxTokenFileSize)
	}

	token := strings.TrimSpace(string(data))
	if token == "" {
		return "", fmt.Errorf("token file %s is empty", path)
	}

	if loose, err := isAccessibleByOthers(path); err == nil && loose {
		warn(cmd, "token file %s is accessible by other users. Restrict it with: chmod 600 %s", path, path)
	}

	return token, nil
}

// isAccessibleByOthers reports whether a file can be read or written by users
// other than its owner. It always reports false on Windows, where access is
// controlled by ACLs rather than permission bits.
func isAccessibleByOthers(path string) (bool, error) {
	if runtime.GOOS == "windows" {
		return false, nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return false, err
	}
	return info.Mode().Perm()&0o077 != 0, nil
}

// newVaultClient builds a Vault client from the global connection flags.
// Callers must defer closeVaultClient.
func newVaultClient(cmd *cobra.Command) (*vaultengine.Client, error) {
	flags := cmd.Flags()
	var cfg vaultengine.ClientConfig
	cfg.Address, _ = flags.GetString("address")
	cfg.Token, _ = flags.GetString("token")
	cfg.Namespace, _ = flags.GetString("namespace")
	cfg.Insecure, _ = flags.GetBool("insecure")
	cfg.Kubernetes, _ = flags.GetBool("kubernetes")
	cfg.Role, _ = flags.GetString("role")
	cfg.AuthPath, _ = flags.GetString("kubernetes-auth-path")
	cfg.CACert, _ = flags.GetString("ca-cert")
	cfg.CAPath, _ = flags.GetString("ca-path")
	cfg.ClientCert, _ = flags.GetString("client-cert")
	cfg.ClientKey, _ = flags.GetString("client-key")
	cfg.TLSServerName, _ = flags.GetString("tls-server-name")
	cfg.AllowInsecureHTTP, _ = flags.GetBool("allow-insecure-http")

	if cfg.Insecure {
		warn(cmd, insecureTLSWarning)
	}

	client, err := vaultengine.NewClient(cfg)
	if err != nil {
		return nil, err
	}
	registerClient(client)
	if client.BatchToken() {
		fmt.Fprintln(cmd.ErrOrStderr(), batchLoginNote)
	}

	if w := plainHTTPWarning(client.Address(), client.Proxy()); w != "" {
		warn(cmd, "%s", w)
	}

	return client, nil
}

const insecureTLSWarning = "TLS certificate verification is disabled (--insecure or VAULT_SKIP_VERIFY). " +
	"Anyone on the network path can impersonate the Vault server and steal the token and secrets. " +
	"Use --ca-cert with your CA certificate instead."

// plainHTTPWarning returns a warning when the token is about to be sent
// unencrypted off the machine: to a remote server, or through a remote proxy
// (proxy may be nil). That is only possible with --allow-insecure-http.
func plainHTTPWarning(address string, proxy *url.URL) string {
	u, err := url.Parse(address)
	if err != nil || !strings.EqualFold(u.Scheme, "http") {
		return ""
	}
	remoteProxy := vaultengine.IsRemoteProxy(proxy)
	if !remoteProxy && vaultengine.IsLoopbackHost(u.Hostname()) {
		return ""
	}
	via := ""
	if remoteProxy {
		// Host only: the proxy URL may contain credentials.
		via = " through proxy " + proxy.Host
	}
	return fmt.Sprintf("connecting to %s%s over unencrypted HTTP. The Vault token and all secrets cross the network in plaintext.", u.Host, via)
}

// closeVaultClient revokes a token obtained through Kubernetes login.
func closeVaultClient(cmd *cobra.Command, client *vaultengine.Client) {
	// Close before unregistering: a Cleanup that runs meanwhile then waits
	// for this revocation instead of exiting while it is in flight.
	if err := client.Close(); err != nil {
		warn(cmd, revokeWarning, err)
	}
	unregisterClient(client)
}

const (
	revokeWarning  = "unable to revoke the Kubernetes login token, it stays valid until it expires: %v"
	batchLoginNote = "NOTE: Kubernetes login returned a batch token; it cannot be revoked and expires after its TTL."
)

// activeClient is the Vault client of the running command. Cleanup closes it
// when Medusa is interrupted, because deferred calls do not run on os.Exit.
var activeClient struct {
	sync.Mutex
	client io.Closer
}

func registerClient(client io.Closer) {
	activeClient.Lock()
	defer activeClient.Unlock()
	activeClient.client = client
}

func unregisterClient(client io.Closer) {
	activeClient.Lock()
	defer activeClient.Unlock()
	if activeClient.client == client {
		activeClient.client = nil
	}
}

// Cleanup revokes the Kubernetes login token of the running command, if any.
// main calls it on Ctrl+C or SIGTERM. Calling it more than once is harmless.
func Cleanup() {
	activeClient.Lock()
	client := activeClient.client
	activeClient.client = nil
	activeClient.Unlock()

	if client == nil {
		return
	}
	if err := client.Close(); err != nil {
		fmt.Fprintf(os.Stderr, "WARNING: "+revokeWarning+"\n", err)
	}
}
