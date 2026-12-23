package vaultengine

import (
	"errors"
	"fmt"
)

// ErrNoKeys means that a LIST request found nothing below a path: it is not
// a folder. It may still be a single secret.
var ErrNoKeys = errors.New("no keys found")

// FolderRead reads the subpaths and secrets of the provided path
func (client *Client) FolderRead(path string) ([]interface{}, error) {
	infix := "/metadata/"

	if client.engineType == "kv1" {
		infix = "/"
	}

	finalPath := client.engine + infix + path

	secret, err := client.vc.Logical().List(finalPath)
	if err != nil {
		return nil, err
	}

	if secret == nil {
		return nil, fmt.Errorf("%w using path [%s] on Vault instance [%s]", ErrNoKeys, finalPath, client.addr)
	}

	keys, ok := secret.Data["keys"].([]interface{})
	if !ok {
		return nil, fmt.Errorf("unexpected LIST response for path [%s]: no list of keys", finalPath)
	}
	return keys, nil
}
