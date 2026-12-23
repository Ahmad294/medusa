package vaultengine

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/hashicorp/vault/api"
)

// SecretWrite writes one secret from a legacy (unversioned) export file.
// In that format a "json-object" key holds the whole secret as a JSON
// string, because the nested layout cannot tell a nested value from a
// folder. Files in the current format are written with WriteSecret, which
// never interprets keys.
func (client *Client) SecretWrite(path string, data map[string]interface{}) error {
	data, err := LegacySecretData(data)
	if err != nil {
		return fmt.Errorf("secret path [%s]: %w", path, err)
	}
	return client.WriteSecret(path, data)
}

// LegacySecretData returns the data a legacy export entry stands for: the
// parsed "json-object" value if there is one, otherwise data itself.
func LegacySecretData(data map[string]interface{}) (map[string]interface{}, error) {
	jsonVal, ok := data["json-object"]
	if !ok {
		return data, nil
	}
	return parseJSONObject(jsonVal)
}

// ErrSecretExists means that a create-only write found a secret already at
// the path, and left it unchanged.
var ErrSecretExists = errors.New("already exists on the server, left unchanged")

// WriteSecret writes data as the new value of the secret at path, exactly
// as given, replacing any value the secret has. It prints a line to stdout
// when the secret was written and returns an error naming the path when it
// was not. Messages never include secret values.
func (client *Client) WriteSecret(path string, data map[string]interface{}) error {
	return client.writeSecret(path, data, false)
}

// CreateSecret writes data only if no secret exists at path. On KV v2 the
// server enforces this with check-and-set version 0, so a secret created
// by someone else after a check is never replaced; the error then wraps
// ErrSecretExists. KV v1 has no such guard: callers check with
// SecretExists first.
func (client *Client) CreateSecret(path string, data map[string]interface{}) error {
	return client.writeSecret(path, data, true)
}

func (client *Client) writeSecret(path string, data map[string]interface{}, createOnly bool) error {
	if err := ValidateSecretPath(path); err != nil {
		return err
	}

	infix := "/data/"

	if client.engineType == "kv1" {
		infix = "/"
	}

	finalPath := client.engine + infix + path

	if data == nil {
		data = map[string]interface{}{}
	}

	// The kv2 engine needs the data wrapped in a "data" key
	finalData := data
	if client.engineType != "kv1" {
		finalData = map[string]interface{}{"data": data}
		if createOnly {
			finalData["options"] = map[string]interface{}{"cas": 0}
		}
	}

	// Vault API errors do not echo the request body, so they are safe to show.
	_, err := client.vc.Logical().Write(finalPath, finalData)
	if err != nil && !createOnly && client.engineType != "kv1" && isCASRequired(err) {
		// The secret requires check-and-set (cas_required, often copied
		// by an earlier import). Replacing it was asked for: write with
		// its current version.
		var version int64
		if version, err = client.currentVersion(path); err == nil {
			finalData["options"] = map[string]interface{}{"cas": version}
			_, err = client.vc.Logical().Write(finalPath, finalData)
		}
	}
	if err != nil {
		if isCASMismatch(err) {
			err = ErrSecretExists
		}
		return &WriteError{Path: path, Err: err}
	}
	fmt.Printf("Secret successfully written to Vault [%s] using path [%s]\n", client.addr, path)
	return nil
}

// WriteError is a secret that could not be written. Its message is one
// line, so a list of failed paths stays readable.
type WriteError struct {
	Path string
	// Metadata is true when the secret's metadata, not its value, could
	// not be written.
	Metadata bool
	Err      error
}

func (e *WriteError) Error() string {
	if e.Metadata {
		return fmt.Sprintf("unable to write the metadata of secret path [%s]: %s", e.Path, describeError(e.Err))
	}
	return fmt.Sprintf("unable to write secret path [%s]: %s", e.Path, describeError(e.Err))
}

func (e *WriteError) Unwrap() error { return e.Err }

// isCASMismatch says whether a KV v2 write was refused because its
// check-and-set version did not match, which for version 0 means the
// secret exists.
func isCASMismatch(err error) bool {
	var respErr *api.ResponseError
	if !errors.As(err, &respErr) || respErr.StatusCode != http.StatusBadRequest {
		return false
	}
	for _, m := range respErr.Errors {
		if strings.Contains(m, "check-and-set parameter did not match") {
			return true
		}
	}
	return false
}

// isCASRequired says whether a KV v2 write was refused because the secret
// or mount requires check-and-set.
func isCASRequired(err error) bool {
	var respErr *api.ResponseError
	if !errors.As(err, &respErr) || respErr.StatusCode != http.StatusBadRequest {
		return false
	}
	for _, m := range respErr.Errors {
		if strings.Contains(m, "check-and-set parameter required") {
			return true
		}
	}
	return false
}

// currentVersion reads the current version of a KV v2 secret from its
// metadata.
func (client *Client) currentVersion(path string) (int64, error) {
	secret, err := client.vc.Logical().Read(client.engine + "/metadata/" + path)
	if err != nil {
		return 0, err
	}
	if secret == nil {
		return 0, ErrSecretNotFound
	}
	n, ok := secret.Data["current_version"].(json.Number)
	if !ok {
		return 0, errors.New("unexpected metadata from the server: no current_version")
	}
	return n.Int64()
}

// parseJSONObject parses the value of a "json-object" entry. It must be a
// string holding exactly one JSON object. Parsing it, instead of pasting the
// string into the request body, prevents the import file from injecting
// additional request fields. Numbers are kept exactly as written.
func parseJSONObject(v interface{}) (map[string]interface{}, error) {
	s, ok := v.(string)
	if !ok {
		return nil, errors.New("the json-object value must be a string containing a JSON object")
	}

	dec := json.NewDecoder(strings.NewReader(s))
	dec.UseNumber()

	var obj map[string]interface{}
	// The decoder error is not included: it can quote parts of the secret.
	if err := dec.Decode(&obj); err != nil || obj == nil {
		return nil, errors.New("the json-object value is not a valid JSON object")
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("the json-object value contains data after the JSON object")
	}
	return obj, nil
}
