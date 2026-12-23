package vaultengine

import (
	"errors"
	"fmt"

	"github.com/jonasvinther/medusa/pkg/exportfile"
)

// ReadMetadata returns the KV v2 metadata of the secret at path, or nil when
// it has only defaults. KV v1 secrets have no metadata: the result is nil.
// It needs read on <mount>/metadata/<path>.
func (client *Client) ReadMetadata(path string) (*exportfile.Metadata, error) {
	if client.engineType == KV1 {
		return nil, nil
	}
	if err := ValidateSecretPath(path); err != nil {
		return nil, err
	}
	secret, err := client.vc.Logical().Read(client.engine + "/metadata/" + path)
	if err != nil {
		return nil, err
	}
	if secret == nil {
		return nil, ErrSecretNotFound
	}
	md, err := exportfile.MetadataFromServer(secret.Data)
	if err != nil {
		return nil, fmt.Errorf("unexpected metadata from the server: %w", err)
	}
	if md.IsZero() {
		return nil, nil
	}
	return md, nil
}

// ErrNoMetadataInKV1 means that metadata was to be written to a KV v1 mount,
// which cannot store it.
var ErrNoMetadataInKV1 = errors.New("KV v1 mounts cannot store secret metadata")

// WriteMetadata sets the KV v2 metadata of the secret at path to md. Every
// field is written, so fields md does not set are reset to their defaults
// and custom metadata md does not have is removed. A nil md resets all.
// It needs create and update on <mount>/metadata/<path>.
func (client *Client) WriteMetadata(path string, md *exportfile.Metadata) error {
	if client.engineType == KV1 {
		return &WriteError{Path: path, Metadata: true, Err: ErrNoMetadataInKV1}
	}
	if err := ValidateSecretPath(path); err != nil {
		return err
	}
	if md == nil {
		md = &exportfile.Metadata{}
	}
	custom := make(map[string]interface{}, len(md.CustomMetadata))
	for k, v := range md.CustomMetadata {
		custom[k] = v
	}
	body := map[string]interface{}{
		"max_versions":         md.MaxVersions,
		"cas_required":         md.CASRequired,
		"delete_version_after": md.DeleteVersionAfter.String(),
		"custom_metadata":      custom,
	}
	if _, err := client.vc.Logical().Write(client.engine+"/metadata/"+path, body); err != nil {
		return &WriteError{Path: path, Metadata: true, Err: err}
	}
	return nil
}
