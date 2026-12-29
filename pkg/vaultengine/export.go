package vaultengine

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"

	"github.com/hashicorp/vault/api"
	"github.com/jonasvinther/medusa/pkg/exportfile"
)

// ErrNothingToExport means that there is neither a folder nor a secret at
// the path given to Export.
var ErrNothingToExport = errors.New("nothing to export")

// Export reads every secret below path, which is relative to the mount and
// may be a folder or a single secret. Every secret is kept with its full
// path below the mount and its data exactly as the server returned it,
// including empty secrets.
//
// Secrets whose latest version is deleted or destroyed are not exported:
// they are listed in the document's Skipped entries instead.
//
// A secret or subfolder that cannot be read does not stop the walk: every
// such path is collected and returned together as ReadErrors, so one run
// shows everything the token cannot read, and no document is returned.
// Failing to list path itself, and a key that a server lists but that is not
// a safe path segment, stop at once.
func (client *Client) Export(path string) (*exportfile.Document, error) {
	root := strings.TrimPrefix(path, "/")
	doc := &exportfile.Document{Root: strings.Trim(root, "/"), HasRoot: true}

	keys, err := client.FolderRead(root)
	switch {
	case errors.Is(err, ErrNoKeys):
		// Not a folder: export it as a single secret, if it is one.
		return doc, client.exportSecret(doc, root)
	case IsForbidden(err):
		// A token may read a single secret without being allowed to list
		// it. If that fails too, the listing error is the answer.
		if client.exportSecret(doc, root) == nil {
			return doc, nil
		}
		return nil, &ListError{Path: client.displayPath(root), Err: err}
	case err != nil:
		return nil, &ListError{Path: client.displayPath(root), Err: err}
	}

	var failed ReadErrors
	if err := client.exportFolder(doc, root, keys, &failed); err != nil {
		return nil, err
	}
	// A path can be a folder and a secret at the same time.
	if err := client.exportSecretAtFolderPath(doc, root, &failed); err != nil {
		return nil, err
	}
	if len(failed) > 0 {
		return nil, failed
	}
	doc.Sort()
	return doc, nil
}

func (client *Client) exportSecret(doc *exportfile.Document, path string) error {
	path = strings.Trim(path, "/")
	if path == "" {
		return fmt.Errorf("%w: mount %s/ is empty", ErrNothingToExport, strings.TrimSuffix(client.engine, "/"))
	}
	if err := ValidateSecretPath(path); err != nil {
		return err
	}
	data, skip, err := client.ReadSecret(path)
	switch {
	case errors.Is(err, ErrSecretNotFound):
		return fmt.Errorf("%w at %s: it is neither a folder nor a secret", ErrNothingToExport, client.displayPath(path))
	case err != nil:
		return ReadErrors{{Path: client.displayPath(path), Err: err}}
	case skip != "":
		doc.Skipped = append(doc.Skipped, exportfile.Skipped{Path: path, Reason: skip})
	default:
		md, err := client.ReadMetadata(path)
		if err != nil {
			return ReadErrors{{Path: client.displayPath(path) + " (metadata)", Err: err}}
		}
		doc.Secrets = append(doc.Secrets, exportfile.Secret{Path: path, Data: data, Metadata: md})
	}
	return nil
}

func (client *Client) exportFolder(doc *exportfile.Document, path string, keys []interface{}, failed *ReadErrors) error {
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
			if err := client.exportFolder(doc, newPath, subKeys, failed); err != nil {
				return err
			}
			continue
		}

		data, skip, err := client.ReadSecret(newPath)
		switch {
		case err != nil:
			*failed = append(*failed, ReadError{Path: client.displayPath(newPath), Err: err})
		case skip != "":
			doc.Skipped = append(doc.Skipped, exportfile.Skipped{Path: strings.Trim(newPath, "/"), Reason: skip})
		default:
			md, err := client.ReadMetadata(strings.Trim(newPath, "/"))
			if err != nil {
				*failed = append(*failed, ReadError{Path: client.displayPath(newPath) + " (metadata)", Err: err})
				continue
			}
			doc.Secrets = append(doc.Secrets, exportfile.Secret{Path: strings.Trim(newPath, "/"), Data: data, Metadata: md})
		}
	}
	return nil
}

// exportSecretAtFolderPath adds the secret stored at path itself to a folder
// export of path. In KV a path can be a folder and a secret at the same time
// (app/db and app/db/child), and listing path finds only what is below it.
//
// Whether path is also a secret is checked by listing its parent, never by
// reading path blindly: a policy such as secret/data/app/* does not cover
// secret/data/app, and a failed blind read must not break exports that work
// today. If the parent cannot be listed, path is read directly: a secret
// there is exported, nothing there is fine, and any other answer is a
// warning, so the secret is never left out silently.
func (client *Client) exportSecretAtFolderPath(doc *exportfile.Document, path string, failed *ReadErrors) error {
	path = strings.Trim(path, "/")
	if path == "" {
		return nil
	}
	leaf := path
	parent := ""
	if i := strings.LastIndex(path, "/"); i >= 0 {
		parent, leaf = path[:i+1], path[i+1:]
	}

	keys, err := client.FolderRead(parent)
	switch {
	case errors.Is(err, ErrNoKeys):
		return nil
	case err != nil:
		listErr := err
		data, skip, err := client.ReadSecret(path)
		switch {
		case errors.Is(err, ErrSecretNotFound):
		case err != nil:
			reason := fmt.Sprintf("listing %s failed (%s)", client.displayPath(parent), describeError(listErr))
			if IsForbidden(listErr) {
				reason = "no list permission on " + client.displayPath(parent)
			}
			fmt.Fprintf(client.warningWriter(), "WARNING: cannot check whether %s is also a secret: %s, and reading it failed (%s)\n", client.displayPath(path), reason, describeError(err))
		case skip != "":
			doc.Skipped = append(doc.Skipped, exportfile.Skipped{Path: path, Reason: skip})
		default:
			md, err := client.ReadMetadata(path)
			if err != nil {
				*failed = append(*failed, ReadError{Path: client.displayPath(path) + " (metadata)", Err: err})
				return nil
			}
			doc.Secrets = append(doc.Secrets, exportfile.Secret{Path: path, Data: data, Metadata: md})
		}
		return nil
	}
	for _, key := range keys {
		if fmt.Sprintf("%v", key) != leaf {
			continue
		}
		data, skip, err := client.ReadSecret(path)
		switch {
		case err != nil:
			*failed = append(*failed, ReadError{Path: client.displayPath(path), Err: err})
		case skip != "":
			doc.Skipped = append(doc.Skipped, exportfile.Skipped{Path: path, Reason: skip})
		default:
			md, err := client.ReadMetadata(path)
			if err != nil {
				*failed = append(*failed, ReadError{Path: client.displayPath(path) + " (metadata)", Err: err})
				return nil
			}
			doc.Secrets = append(doc.Secrets, exportfile.Secret{Path: path, Data: data, Metadata: md})
		}
		return nil
	}
	return nil
}

// SetWarningWriter sets where warnings go; the default is stderr.
func (client *Client) SetWarningWriter(w io.Writer) {
	client.warnings = w
}

func (client *Client) warningWriter() io.Writer {
	if client.warnings == nil {
		return os.Stderr
	}
	return client.warnings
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

// DisplayPath is displayPath for callers outside the package.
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
	fmt.Fprintf(&b, "%d path(s) could not be read:", len(e))
	for _, r := range e {
		fmt.Fprintf(&b, "\n  %s: %s", r.Path, describeError(r.Err))
	}
	return b.String()
}

var multiErrorPrefix = regexp.MustCompile(`^\d+ errors? occurred: `)

// numberInError matches a number that a server quotes when it cannot parse
// it, as in "json: cannot unmarshal number 1e400 into Go value". The number
// is a secret value.
var numberInError = regexp.MustCompile(`number \S+ into`)

// describeError shortens a Vault API error to its status code and messages
// on one line. Vault error responses never contain secret values.
func describeError(err error) string {
	var respErr *api.ResponseError
	if errors.As(err, &respErr) {
		msgs := make([]string, 0, len(respErr.Errors))
		for _, m := range respErr.Errors {
			// Vault wraps messages as "1 error occurred: * permission denied".
			m = multiErrorPrefix.ReplaceAllString(strings.Join(strings.Fields(m), " "), "")
			m = numberInError.ReplaceAllString(m, "number <withheld> into")
			msgs = append(msgs, strings.TrimSpace(strings.TrimPrefix(m, "*")))
		}
		return fmt.Sprintf("HTTP %d: %s", respErr.StatusCode, strings.Join(msgs, "; "))
	}
	return numberInError.ReplaceAllString(strings.Join(strings.Fields(err.Error()), " "), "number <withheld> into")
}
