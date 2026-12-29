package vaultengine

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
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

// WritesKey reports whether writing data stores a top-level key named key.
// For a legacy file (legacy set), a "json-object" entry stands for the
// whole secret, as in SecretWrite.
func WritesKey(data map[string]interface{}, key string, legacy bool) bool {
	if jsonVal, ok := data["json-object"]; legacy && ok {
		obj, err := parseJSONObject(jsonVal)
		if err != nil {
			return false
		}
		data = obj
	}
	_, ok := data[key]
	return ok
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

// WriteSecret writes data as the new value of the secret at path, exactly
// as given. It prints a line to stdout when the secret was written and
// returns an error naming the path when it was not. Messages never include
// secret values.
func (client *Client) WriteSecret(path string, data map[string]interface{}) error {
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
	}

	// Vault API errors do not echo the request body, so they are safe to show.
	_, err := client.vc.Logical().Write(finalPath, finalData)
	if err != nil {
		return &WriteError{Path: path, Err: err}
	}
	fmt.Printf("Secret successfully written to Vault [%s] using path [%s]\n", client.addr, path)
	return nil
}

// WriteError is a secret that could not be written. Its message is one
// line, so a list of failed paths stays readable.
type WriteError struct {
	Path string
	Err  error
}

func (e *WriteError) Error() string {
	return fmt.Sprintf("unable to write secret path [%s]: %s", e.Path, describeError(e.Err))
}

func (e *WriteError) Unwrap() error { return e.Err }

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
