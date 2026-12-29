package vaultengine

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"

	"github.com/hashicorp/vault/api"
)

// Folder defines a level of the Vault structure
type Folder map[string]interface{}

// FolderExport will export all subfolders and secrets from a specified location
func (client *Client) FolderExport(path string) (Folder, error) {
	baseFolder := make(Folder)
	subFolders := make(Folder)

	err := client.PathReader(&subFolders, path)
	if err != nil {
		return nil, err
	}

	path = strings.TrimSuffix(path, "/")
	parts := strings.Split(path, "/")

	buildFolderStructure(&baseFolder, parts, subFolders)

	return baseFolder, nil
}

// SecretExport exports the single secret at path, nested under its full path
// like a folder export, so the file imports the same way.
func (client *Client) SecretExport(path string) (Folder, error) {
	path = strings.Trim(path, "/")
	if path == "" {
		return nil, fmt.Errorf("nothing to export: mount %s/ is empty", strings.TrimSuffix(client.engine, "/"))
	}
	if err := ValidateSecretPath(path); err != nil {
		return nil, err
	}

	data, err := client.SecretRead(path)
	if errors.Is(err, ErrSecretNotFound) {
		return nil, fmt.Errorf("nothing to export at %s: it is neither a folder nor a secret", client.displayPath(path))
	}
	if err != nil {
		return nil, ReadErrors{{Path: client.displayPath(path), Err: err}}
	}
	if data == nil {
		return nil, fmt.Errorf("secret %s has no readable version: its latest version is deleted or destroyed", client.displayPath(path))
	}

	parts := strings.Split(path, "/")
	leaf := Folder{parts[len(parts)-1]: data}
	if len(parts) == 1 {
		return leaf, nil
	}
	base := make(Folder)
	buildFolderStructure(&base, parts[:len(parts)-1], leaf)
	return base, nil
}

// buildFolderStructure creates the base tree structure
func buildFolderStructure(parentFolder *Folder, parts []string, subFolders Folder) {
	nextPart := parts[0]
	parts = parts[1:]
	newSubFolder := make(Folder)

	if len(parts) == 0 {
		// If we are at the root level we overwrite the rootfolder with it's subfolder
		// so that we don't get empty keys in our export
		if nextPart == "" {
			*parentFolder = subFolders
		} else {
			(*parentFolder)[nextPart] = subFolders
		}

	} else {
		buildFolderStructure(&newSubFolder, parts, subFolders)
		(*parentFolder)[nextPart] = newSubFolder
	}
}

// PathReader recursively reads the provided path and all subpaths.
//
// A secret or subfolder that cannot be read does not stop the walk: every
// such path is collected and returned together as ReadErrors, so one run
// shows everything the token cannot read. Failing to list path itself, and
// a key that a server lists but that is not a safe path segment, stop at
// once.
func (client *Client) PathReader(parentFolder *Folder, path string) error {
	keys, err := client.FolderRead(path)
	if err != nil {
		return &ListError{Path: client.displayPath(path), Err: err}
	}

	var failed ReadErrors
	if err := client.readFolder(parentFolder, path, keys, &failed); err != nil {
		return err
	}
	if len(failed) > 0 {
		return failed
	}
	return nil
}

func (client *Client) readFolder(parentFolder *Folder, path string, keys []interface{}, failed *ReadErrors) error {
	for _, key := range keys {
		strKey := fmt.Sprintf("%v", key)
		newPath, err := childPath(path, strKey)
		if err != nil {
			return err
		}

		if IsFolder(strKey) {
			subKeys, err := client.FolderRead(newPath)
			if err != nil {
				*failed = append(*failed, ReadError{Path: client.displayPath(newPath), Err: err})
				continue
			}

			subFolder := make(Folder)
			keyName := strings.Replace(strKey, "/", "", -1)

			if err := client.readFolder(&subFolder, newPath, subKeys, failed); err != nil {
				return err
			}

			if (*parentFolder)[keyName] != nil {
				for key, elem := range (*parentFolder)[keyName].(map[string]interface{}) {
					subFolder[key] = elem
				}
			}
			(*parentFolder)[keyName] = subFolder
		} else {
			s, err := client.SecretRead(newPath)
			if err != nil {
				*failed = append(*failed, ReadError{Path: client.displayPath(newPath), Err: err})
				continue
			}
			if len(s) > 0 {
				(*parentFolder)[strKey] = s
			}
		}
	}

	return nil
}

// AddSecretAtFolderPath adds the secret stored at path itself to export, a
// folder export of path. In KV a path can be a folder and a secret at the
// same time (app/db and app/db/child), and listing path finds only what is
// below it.
//
// Whether path is also a secret is checked by listing its parent, never by
// reading path blindly: a policy such as secret/data/app/* does not cover
// secret/data/app, and a blind read would break exports that work today. If
// the parent cannot be listed (HTTP 403), a warning goes to w and the export
// goes on without the check.
func (client *Client) AddSecretAtFolderPath(export Folder, path string, w io.Writer) error {
	path = strings.Trim(path, "/")
	if path == "" {
		return nil
	}
	parts := strings.Split(path, "/")
	leaf := parts[len(parts)-1]
	parent := EnsureFolder(strings.Join(parts[:len(parts)-1], "/"))
	if parent == "/" {
		parent = ""
	}

	keys, err := client.FolderRead(parent)
	switch {
	case errors.Is(err, ErrNoKeys):
		return nil
	case IsForbidden(err):
		fmt.Fprintf(w, "WARNING: cannot check whether %s is also a secret: no list permission on %s\n", client.displayPath(path), client.displayPath(parent))
		return nil
	case err != nil:
		return err
	}
	isSecret := false
	for _, key := range keys {
		if fmt.Sprintf("%v", key) == leaf {
			isSecret = true
			break
		}
	}
	if !isSecret {
		return nil
	}

	data, err := client.SecretRead(path)
	if err != nil {
		return ReadErrors{{Path: client.displayPath(path), Err: err}}
	}
	if data == nil {
		// Latest version deleted or destroyed: nothing to export.
		return nil
	}

	node := export
	for _, part := range parts {
		next, ok := node[part].(Folder)
		if !ok {
			return fmt.Errorf("unable to add secret %s to the export: no folder for it", client.displayPath(path))
		}
		node = next
	}
	for key := range data {
		if _, taken := node[key]; taken {
			return fmt.Errorf("unable to export %s: its key %q has the same name as an entry below %s/", client.displayPath(path), key, client.displayPath(path))
		}
	}
	for key, value := range data {
		node[key] = value
	}
	return nil
}

// ListError is a folder that could not be listed. Its message is one line.
type ListError struct {
	Path string
	Err  error
}

func (e *ListError) Error() string { return e.Path + ": " + describeError(e.Err) }

func (e *ListError) Unwrap() error { return e.Err }

// IsForbidden reports whether err is an HTTP 403 answer from the server.
func IsForbidden(err error) bool {
	var respErr *api.ResponseError
	return errors.As(err, &respErr) && respErr.StatusCode == http.StatusForbidden
}

// displayPath is the path as an operator writes it: mount and secret path,
// without the KV v2 API infix.
func (client *Client) displayPath(path string) string {
	return strings.TrimSuffix(client.engine, "/") + "/" + strings.TrimPrefix(path, "/")
}

// DisplayPath returns path as shown to users: below the mount, without a
// leading slash.
func (client *Client) DisplayPath(path string) string {
	return client.displayPath(path)
}

// ReadError is a secret or folder that could not be read.
type ReadError struct {
	Path string
	Err  error
}

// ReadErrors lists every secret and folder that an export could not read.
type ReadErrors []ReadError

func (e ReadErrors) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%d path(s) could not be read, nothing was exported:", len(e))
	for _, r := range e {
		fmt.Fprintf(&b, "\n  %s: %s", r.Path, describeError(r.Err))
	}
	return b.String()
}

var multiErrorPrefix = regexp.MustCompile(`^\d+ errors? occurred: `)

// describeError shortens a Vault API error to its status code and messages
// on one line. Vault error responses never contain secret values.
// DescribeError shortens an error to one line; see describeError.
func DescribeError(err error) string {
	return describeError(err)
}

func describeError(err error) string {
	var respErr *api.ResponseError
	if errors.As(err, &respErr) {
		msgs := make([]string, 0, len(respErr.Errors))
		for _, m := range respErr.Errors {
			// Vault wraps messages as "1 error occurred: * permission denied".
			m = multiErrorPrefix.ReplaceAllString(strings.Join(strings.Fields(m), " "), "")
			msgs = append(msgs, strings.TrimSpace(strings.TrimPrefix(m, "*")))
		}
		return fmt.Sprintf("HTTP %d: %s", respErr.StatusCode, strings.Join(msgs, "; "))
	}
	return strings.Join(strings.Fields(err.Error()), " ")
}
