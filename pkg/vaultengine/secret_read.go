package vaultengine

import (
	"encoding/json"
	"errors"
	"reflect"
)

// ErrSecretNotFound means that no secret exists at the path read.
var ErrSecretNotFound = errors.New("listed but has no readable version (metadata only, or removed during the export)")

// SecretRead reads one secret. It returns nil and no error when the latest
// version of a KV v2 secret is deleted or destroyed: such a secret has no
// readable value. Errors never include secret values.
func (client *Client) SecretRead(path string) (map[string]interface{}, error) {
	infix := "/data/"

	if client.engineType == "kv1" {
		infix = "/"
	}

	finalPath := client.engine + infix + path

	secret, err := client.vc.Logical().Read(finalPath)
	if err != nil {
		return nil, err
	}

	if secret == nil {
		return nil, ErrSecretNotFound
	}

	// kv1
	if client.engineType == "kv1" {
		return secret.Data, nil
	}

	// kv2
	m, ok := secret.Data["data"].(map[string]interface{})
	if !ok {
		if latestVersionDeleted(secret.Data["metadata"]) {
			return nil, nil
		}
		return nil, errors.New("unexpected data format")
	}

	// Some secrets are not in the default key/value format.
	// We need to test every secret to verify if it differs from
	// the default key/value format.
	stringifyJSON := false
	for _, element := range m {
		if element != nil {
			switch reflect.TypeOf(element).Kind() {
			case reflect.Slice, reflect.Array, reflect.Map:
				stringifyJSON = true
			}
		}
	}

	if stringifyJSON {
		out, err := json.Marshal(m)
		if err != nil {
			// The marshal error is not included: it can quote a value.
			return nil, errors.New("unable to encode the secret as JSON")
		}
		m = map[string]interface{}{"json-object": string(out)}
	}

	return m, nil
}

// latestVersionDeleted reports whether KV v2 metadata says that the version
// read is deleted (deletion_time is set) or destroyed.
func latestVersionDeleted(metadata interface{}) bool {
	md, ok := metadata.(map[string]interface{})
	if !ok {
		return false
	}
	if destroyed, _ := md["destroyed"].(bool); destroyed {
		return true
	}
	deletion, _ := md["deletion_time"].(string)
	return deletion != ""
}
