package vaultengine

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"

	vault "github.com/hashicorp/vault/api"
	auth "github.com/hashicorp/vault/api/auth/kubernetes"
)

// ClientConfig holds everything needed to connect and authenticate to Vault.
type ClientConfig struct {
	Address    string
	Token      string
	Namespace  string
	Insecure   bool
	Kubernetes bool
	Role       string
	AuthPath   string

	// TLS settings. Empty values fall back to the standard Vault environment
	// variables (VAULT_CACERT, VAULT_CAPATH, VAULT_CLIENT_CERT,
	// VAULT_CLIENT_KEY, VAULT_TLS_SERVER_NAME).
	CACert        string
	CAPath        string
	ClientCert    string
	ClientKey     string
	TLSServerName string

	// AllowInsecureHTTP permits plain http:// addresses that are not on the
	// local machine. Without it such addresses are refused, because the
	// token would cross the network unencrypted.
	AllowInsecureHTTP bool

	// kubernetesTokenPath overrides the service account token location.
	// Only used by tests.
	kubernetesTokenPath string
}

// Client describes a connection to a Vault instance.
type Client struct {
	addr string
	// proxy is the HTTP proxy requests to addr go through, or nil.
	proxy      *url.URL
	namespace  string
	engine     string
	engineType string
	// mu guards loggedIn: Close may be called from a signal handler while
	// the command's own deferred Close runs.
	mu sync.Mutex
	// loggedIn is true when the token was obtained by Medusa itself through
	// Kubernetes login, and must therefore be revoked by Close.
	loggedIn bool
	// batchToken is true when Kubernetes login returned a batch token, which
	// Vault cannot revoke; it expires after its TTL.
	batchToken bool
	vc         *vault.Client
	// warnings is where export warnings go; nil means stderr.
	warnings io.Writer
}

// NewClient creates a Vault client and, if requested, logs in with the
// Kubernetes service account token. Call Close when done.
func NewClient(cfg ClientConfig) (*Client, error) {
	client := &Client{
		addr:      cfg.Address,
		namespace: cfg.Namespace,
	}

	if err := client.newVaultClient(cfg); err != nil {
		return nil, err
	}

	return client, nil
}

// Close revokes the token obtained through Kubernetes login so that it does
// not stay valid after Medusa exits. Tokens supplied by the user are left
// untouched, and so are batch tokens, which Vault cannot revoke. It is safe
// to call Close more than once, also concurrently.
func (client *Client) Close() error {
	client.mu.Lock()
	defer client.mu.Unlock()
	if !client.loggedIn {
		return nil
	}
	client.loggedIn = false
	return client.vc.Auth().Token().RevokeSelf("")
}

// BatchToken reports whether Kubernetes login returned a batch token. Batch
// tokens cannot be revoked, so Close leaves them to expire after their TTL.
func (client *Client) BatchToken() bool {
	return client.batchToken
}

// UseEngine defines which engine the Vault client will use
func (client *Client) UseEngine(engine string) {
	client.engine = engine
}

// KV engine versions, as used by --engine-type.
const (
	KV1 = "kv1"
	KV2 = "kv2"
)

// Mount is the secrets engine mount that holds a path.
type Mount struct {
	// Path is the mount path without a trailing slash, e.g. "team/kv".
	Path string
	// Version is KV1 or KV2.
	Version string
}

// LookupMount asks the server which mount holds path and which KV version
// it uses, and returns the mount and the rest of the path below it (ending
// in "/"). Both HashiCorp Vault and OpenBao answer this through
// sys/internal/ui/mounts, for any token that has access to the path.
//
// It never guesses: if the lookup fails, or the mount is not a KV engine,
// it returns an error. Writing with the wrong KV version reports success
// while storing data at the wrong place.
func (client *Client) LookupMount(path string) (Mount, string, error) {
	path = strings.TrimPrefix(path, "/")
	if err := ValidateSecretPath(path); err != nil {
		return Mount{}, "", err
	}

	secret, err := client.vc.Logical().Read("sys/internal/ui/mounts/" + path)
	if err != nil {
		return Mount{}, "", fmt.Errorf("unable to find the mount for %q: %s", path, describeError(err))
	}
	if secret == nil || secret.Data == nil {
		return Mount{}, "", fmt.Errorf("unable to find the mount for %q: empty response from the server", path)
	}

	mountPath, _ := secret.Data["path"].(string)
	mountPath = strings.TrimSuffix(mountPath, "/")
	if mountPath == "" || (path != mountPath && !strings.HasPrefix(path, mountPath+"/")) {
		return Mount{}, "", fmt.Errorf("unable to find the mount for %q: the server returned mount %q", path, mountPath)
	}

	version, err := kvVersion(secret.Data)
	if err != nil {
		return Mount{}, "", fmt.Errorf("mount %s/: %w", mountPath, err)
	}

	rest := strings.TrimPrefix(strings.TrimPrefix(path, mountPath), "/")
	return Mount{Path: mountPath, Version: version}, EnsureFolder(rest), nil
}

// kvVersion reads the KV version from a sys/internal/ui/mounts response.
// KV v1 mounts report version "1", or no version at all when they were
// enabled without one.
func kvVersion(data map[string]interface{}) (string, error) {
	engineType, _ := data["type"].(string)
	if engineType != "kv" && engineType != "generic" {
		return "", fmt.Errorf("is a %q secrets engine, not a KV store", engineType)
	}
	options, _ := data["options"].(map[string]interface{})
	switch v, _ := options["version"].(string); v {
	case "", "1":
		return KV1, nil
	case "2":
		return KV2, nil
	default:
		return "", fmt.Errorf("unsupported KV version %q", v)
	}
}

// Address returns the address of the Vault server the client talks to.
func (client *Client) Address() string {
	return client.addr
}

// Proxy returns the HTTP proxy that requests to Address go through, or nil
// when they go directly. The URL may hold proxy credentials: print only its
// Host.
func (client *Client) Proxy() *url.URL {
	return client.proxy
}

// CheckTransportSecurity refuses addresses that would send the Vault token
// over the network unencrypted: http:// to anything other than the local
// machine, unless allowInsecureHTTP is set. proxy is the HTTP proxy the
// request goes through, or nil. A plain-HTTP request through a proxy that is
// not on the local machine leaves the machine even when the Vault address is
// a loopback address, so it is refused too.
func CheckTransportSecurity(address string, proxy *url.URL, allowInsecureHTTP bool) error {
	u, err := url.Parse(address)
	if err != nil {
		return fmt.Errorf("invalid Vault address %q: %w", address, err)
	}

	switch strings.ToLower(u.Scheme) {
	case "https", "unix":
		// Through a proxy, https is tunnelled with CONNECT and still
		// verified end to end.
		return nil
	case "http":
		if allowInsecureHTTP {
			return nil
		}
		if IsRemoteProxy(proxy) {
			return fmt.Errorf("refusing to send the Vault token over unencrypted HTTP through proxy %s: use https, or pass --allow-insecure-http if the connection is protected by other means", proxy.Host)
		}
		if IsLoopbackHost(u.Hostname()) {
			return nil
		}
		return fmt.Errorf("refusing to send the Vault token over unencrypted HTTP to %s: use https, or pass --allow-insecure-http if the connection is protected by other means", u.Host)
	default:
		return fmt.Errorf("unsupported scheme in Vault address %q: use https://", address)
	}
}

// IsRemoteProxy reports whether proxy is set and not on the local machine.
func IsRemoteProxy(proxy *url.URL) bool {
	return proxy != nil && !IsLoopbackHost(proxy.Hostname())
}

// IsLoopbackHost reports whether host refers to the local machine.
func IsLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// SetEngineType defines which KV version the client uses: KV1 or KV2.
func (client *Client) SetEngineType(engineType string) {
	client.engineType = engineType
}

// EngineType returns the KV version set with SetEngineType.
func (client *Client) EngineType() string {
	return client.engineType
}

func (client *Client) newVaultClient(cfg ClientConfig) error {
	// DefaultConfig reads the standard Vault environment variables, so a CA
	// bundle given through VAULT_CACERT etc. is honoured.
	config := vault.DefaultConfig()
	if config.Error != nil {
		return fmt.Errorf("invalid Vault configuration in the environment: %w", config.Error)
	}

	if cfg.Address != "" {
		config.Address = cfg.Address
		// VAULT_AGENT_ADDR would otherwise silently take precedence over an
		// address the user gave explicitly, sending the token elsewhere.
		config.AgentAddress = ""
	}

	// Values given here override the environment variables read above.
	if err := config.ConfigureTLS(&vault.TLSConfig{
		CACert:        cfg.CACert,
		CAPath:        cfg.CAPath,
		ClientCert:    cfg.ClientCert,
		ClientKey:     cfg.ClientKey,
		TLSServerName: cfg.TLSServerName,
	}); err != nil {
		return fmt.Errorf("invalid TLS configuration: %w", err)
	}

	transport, ok := config.HttpClient.Transport.(*http.Transport)
	if !ok || transport.TLSClientConfig == nil {
		return errors.New("unexpected HTTP transport in Vault client")
	}
	// Certificate verification is controlled only by cfg.Insecure, so the
	// caller always knows (and can warn) when it is disabled.
	transport.TLSClientConfig.InsecureSkipVerify = cfg.Insecure // #nosec G402 -- explicit operator opt-in (--insecure / VAULT_SKIP_VERIFY), warned on every run
	if transport.TLSClientConfig.MinVersion < tls.VersionTLS12 {
		transport.TLSClientConfig.MinVersion = tls.VersionTLS12
	}

	address := config.Address
	if config.AgentAddress != "" {
		address = config.AgentAddress
	}

	// VAULT_PROXY_ADDR and VAULT_HTTP_PROXY route every request through the
	// proxy, loopback addresses included, so ask the transport which proxy
	// this address will really use.
	target, err := url.Parse(address)
	if err != nil {
		return fmt.Errorf("invalid Vault address %q: %w", address, err)
	}
	var proxy *url.URL
	if transport.Proxy != nil {
		if proxy, err = transport.Proxy(&http.Request{URL: target}); err != nil {
			return fmt.Errorf("invalid proxy configuration: %w", err)
		}
	}
	if err := CheckTransportSecurity(address, proxy, cfg.AllowInsecureHTTP); err != nil {
		return err
	}
	client.addr = address
	client.proxy = proxy

	vc, err := vault.NewClient(config)
	if err != nil {
		return err
	}

	client.vc = vc

	if cfg.Namespace != "" {
		client.vc.SetNamespace(cfg.Namespace)
	}

	if cfg.Token != "" {
		client.vc.SetToken(cfg.Token)
	}

	// Authenticate using Kubernetes JWT if kubernetes flag is set
	if cfg.Kubernetes {
		authPath := cfg.AuthPath
		if authPath == "" {
			authPath = "kubernetes"
		}

		opts := []auth.LoginOption{auth.WithMountPath(authPath)}
		if cfg.kubernetesTokenPath != "" {
			opts = append(opts, auth.WithServiceAccountTokenPath(cfg.kubernetesTokenPath))
		}

		kubernetesAuth, err := auth.NewKubernetesAuth(cfg.Role, opts...)
		if err != nil {
			return err
		}

		authInfo, err := vc.Auth().Login(context.Background(), kubernetesAuth)
		if err != nil {
			return err
		}
		if authInfo == nil || authInfo.Auth == nil {
			return errors.New("kubernetes login returned no token")
		}
		client.vc.SetToken(authInfo.Auth.ClientToken)
		// Batch tokens have no accessor and cannot be revoked: Vault answers
		// revoke-self with HTTP 400 "batch tokens cannot be revoked".
		if authInfo.Auth.Accessor == "" {
			client.batchToken = true
		} else {
			client.loggedIn = true
		}
	}

	return nil
}
