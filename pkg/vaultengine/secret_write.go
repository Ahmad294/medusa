package vaultengine

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

// SecretWrite writes one secret to Vault. It prints the outcome and returns
// an error when the secret was not written. Messages never include secret
// values.
func (client *Client) SecretWrite(path string, data map[string]interface{}) error {
	if err := ValidateSecretPath(path); err != nil {
		fmt.Printf("Error while writing secret. %s\n", err)
		return err
	}

	infix := "/data/"

	if client.engineType == "kv1" {
		infix = "/"
	}

	finalPath := client.engine + infix + path

	// If the data object has the json-object key it means that the secret
	// is not in the default key/value format: the value holds the whole
	// secret as a JSON object.
	secretData := data
	if jsonVal, ok := data["json-object"]; ok {
		obj, err := parseJSONObject(jsonVal)
		if err != nil {
			fmt.Printf("Error while writing secret to path [%s]. %s\n", path, err)
			return fmt.Errorf("secret path [%s]: %w", path, err)
		}
		secretData = obj
	}

	// The kv2 engine needs the data wrapped in a "data" key
	finalData := secretData
	if client.engineType != "kv1" {
		finalData = map[string]interface{}{"data": secretData}
	}

	// Vault API errors do not echo the request body, so they are safe to show.
	_, err := client.vc.Logical().Write(finalPath, finalData)
	if err != nil {
		fmt.Printf("Error while writing secret. %s\n", err)
		return fmt.Errorf("unable to write secret path [%s]: %w", path, err)
	}
	fmt.Printf("Secret successfully written to Vault [%s] using path [%s]\n", client.addr, path)
	return nil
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
