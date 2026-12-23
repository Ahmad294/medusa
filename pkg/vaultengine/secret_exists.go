package vaultengine

// SecretExists reports whether a secret exists at path.
//
// On KV v2 it reads the secret's metadata, never its value, so a token
// only needs read on <mount>/metadata/<path>. A secret whose latest
// version is deleted or destroyed still exists: it has metadata and
// versions, and writing to it would add a version on top of them. On KV v1,
// which has no metadata, it reads the secret itself.
func (client *Client) SecretExists(path string) (bool, error) {
	if err := ValidateSecretPath(path); err != nil {
		return false, err
	}
	p := client.engine + "/metadata/" + path
	if client.engineType == KV1 {
		p = client.engine + "/" + path
	}
	secret, err := client.vc.Logical().Read(p)
	if err != nil {
		return false, err
	}
	return secret != nil, nil
}
