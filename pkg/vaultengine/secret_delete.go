package vaultengine

import (
	"fmt"

	"github.com/hashicorp/vault/api"
)

// deleteError is a secret the server refused to delete. Its message is one
// line: the path below the mount and the server's answer.
type deleteError struct {
	path string
	err  error
}

func (e *deleteError) Error() string { return e.path + ": " + describeError(e.err) }

func (e *deleteError) Unwrap() error { return e.err }

// CollectPaths will retrieve all paths to secrets defined under the given path
func (client *Client) CollectPaths(path string) ([]string, error) {
	var secretPaths []string
	folder, err := client.FolderRead(path)
	if err != nil {
		return nil, err
	}

	for _, key := range folder {
		strKey := fmt.Sprintf("%v", key)
		newPath, err := childPath(path, strKey)
		if err != nil {
			return nil, err
		}
		newPath = CleanupPath(newPath)

		if IsFolder(strKey) {
			t, err := client.CollectPaths(newPath)
			secretPaths = append(secretPaths, t...)
			if err != nil {
				return nil, err
			}
		} else {
			// client.SecretDelete(newPath)
			secretPaths = append(secretPaths, newPath)
		}
	}

	return secretPaths, nil
}

// SecretDelete deletet a Vault secret by given path
func (client *Client) SecretDelete(path string) (*api.Secret, error) {
	if err := ValidateSecretPath(path); err != nil {
		return nil, err
	}

	infix := "/metadata"

	if client.engineType == "kv1" {
		infix = "/"
	}

	finalPath := client.engine + infix + path

	result, err := client.vc.Logical().Delete(finalPath)
	if err != nil {
		return nil, &deleteError{path: client.displayPath(path), err: err}
	}

	return result, nil
}
