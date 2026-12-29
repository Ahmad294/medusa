package vaultengine

import (
	"encoding/json"
	"math"

	"github.com/hashicorp/vault/api"
)

// SecretExists reports whether a secret exists at path.
//
// On KV v2 it reads the secret's metadata, never its value, so a token
// only needs read on <mount>/metadata/<path>. A secret whose latest
// version is deleted or destroyed still exists: it has metadata and
// versions, and writing to it would add a version on top of them. A path
// that has only metadata (current_version 0, for example created through
// <mount>/metadata with custom_metadata) has no value to keep, so it does
// not exist: a create-only write succeeds there and keeps the metadata. On
// KV v1, which has no metadata, it reads the secret itself.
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
	if secret == nil {
		return false, nil
	}
	if client.engineType == KV1 {
		return true, nil
	}
	// A missing or unexpected current_version counts as existing, so a
	// doubt never leads to a write.
	version, ok := currentVersionOf(secret)
	return !ok || version > 0, nil
}

// currentVersionOf returns the current_version of KV v2 metadata. ok is
// false when it is missing or not a non-negative whole number.
func currentVersionOf(metadata *api.Secret) (version int64, ok bool) {
	switch v := metadata.Data["current_version"].(type) {
	case json.Number:
		n, err := v.Int64()
		return n, err == nil && n >= 0
	case float64:
		if v < 0 || v != math.Trunc(v) || v > 1<<53 {
			return 0, false
		}
		return int64(v), true
	}
	return 0, false
}
