package vaultengine

import (
	"context"
	"errors"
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

	// kubernetesTokenPath overrides the service account token location.
	// Only used by tests.
	kubernetesTokenPath string
}

// Client describes a connection to a Vault instance.
type Client struct {
	addr       string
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

func (client *Client) MountpathSplitPrefix(path string) (string, string, error) {
	// Split Engine mountpath from path

	r := client.vc.NewRequest("GET", "/v1/sys/internal/ui/mounts/"+path)
	resp, err := client.vc.RawRequest(r)
	if resp != nil {
		defer resp.Body.Close()
	}
	if err != nil {
		// any 404 indicates k/v v1
		if resp != nil && resp.StatusCode == 404 {
			return "", path, nil
		}
		return "", "", err
	}

	secret, err := vault.ParseSecret(resp.Body)
	if err != nil {
		return "", "", err
	}
	if secret == nil {
		return "", "", errors.New("nil response from pre-flight request")
	}
	var mountPath string
	if mountPathRaw, ok := secret.Data["path"]; ok {
		mountPath = mountPathRaw.(string)
	}

	mountPath = strings.TrimSuffix(mountPath, "/")
	suffix := strings.Replace(path, mountPath, "", 1)
	suffix = EnsureFolder(strings.TrimPrefix(suffix, "/"))

	return mountPath, suffix, nil
}

// SetEngineType defines which vault secret engine type that is being used
func (client *Client) SetEngineType(engineType string) {
	client.engineType = engineType
}

func (client *Client) newVaultClient(cfg ClientConfig) error {
	config := vault.Config{Address: cfg.Address}

	// Enable insecure
	if err := config.ConfigureTLS(&vault.TLSConfig{
		Insecure: cfg.Insecure,
	}); err != nil {
		return err
	}

	vc, err := vault.NewClient(&config)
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
