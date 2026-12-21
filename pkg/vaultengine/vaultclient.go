package vaultengine

import (
	"context"
	"errors"
	"strings"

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
	// loggedIn is true when the token was obtained by Medusa itself through
	// Kubernetes login, and must therefore be revoked by Close.
	loggedIn bool
	vc       *vault.Client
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
// untouched. It is safe to call Close more than once.
func (client *Client) Close() error {
	if !client.loggedIn {
		return nil
	}
	client.loggedIn = false
	return client.vc.Auth().Token().RevokeSelf("")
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
		client.loggedIn = true
	}

	return nil
}
