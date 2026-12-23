package vaultengine

import (
	"errors"
)

// ErrSecretNotFound means that no secret exists at the path read.
var ErrSecretNotFound = errors.New("listed but has no readable version (metadata only, or removed during the export)")

// Reasons for which ReadSecret returns no data.
const (
	SkipDeleted   = "latest version is deleted"
	SkipDestroyed = "latest version is destroyed"
)

// ReadSecret reads one secret and returns its data exactly as the server
// returned it: nested objects, lists, numbers (as json.Number) and null
// values are kept as they are, and an empty secret is an empty map.
//
// When the latest version of a KV v2 secret is deleted or destroyed, the
// secret has no readable value: ReadSecret returns no data and skip says
// why. Errors never include secret values.
func (client *Client) ReadSecret(path string) (data map[string]interface{}, skip string, err error) {
	infix := "/data/"

	if client.engineType == "kv1" {
		infix = "/"
	}

	finalPath := client.engine + infix + path

	secret, err := client.vc.Logical().Read(finalPath)
	if err != nil {
		return nil, "", err
	}

	if secret == nil {
		return nil, "", ErrSecretNotFound
	}

	// kv1
	if client.engineType == "kv1" {
		if secret.Data == nil {
			return map[string]interface{}{}, "", nil
		}
		return secret.Data, "", nil
	}

	// kv2
	m, ok := secret.Data["data"].(map[string]interface{})
	if !ok {
		if reason := deletedReason(secret.Data["metadata"]); reason != "" {
			return nil, reason, nil
		}
		return nil, "", errors.New("unexpected data format")
	}
	return m, "", nil
}

// deletedReason says whether KV v2 metadata marks the version read as
// destroyed or deleted (deletion_time is set). It is empty otherwise.
func deletedReason(metadata interface{}) string {
	md, ok := metadata.(map[string]interface{})
	if !ok {
		return ""
	}
	if destroyed, _ := md["destroyed"].(bool); destroyed {
		return SkipDestroyed
	}
	if deletion, _ := md["deletion_time"].(string); deletion != "" {
		return SkipDeleted
	}
	return ""
}
