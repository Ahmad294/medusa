package cmd

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/jonasvinther/medusa/pkg/encrypt"
	"github.com/jonasvinther/medusa/pkg/importer"
	"github.com/jonasvinther/medusa/pkg/vaultengine"

	"github.com/spf13/cobra"
)

func init() {
	rootCmd.AddCommand(importCmd)
	importCmd.PersistentFlags().BoolP("decrypt", "d", false, "Decrypt the Vault data before importing")
	addDecryptFlags(importCmd)
	addEngineTypeFlag(importCmd)
}

var importCmd = &cobra.Command{
	Use:   "import [vault path] ['file' to import | '-' read from stdin]",
	Short: "Import a yaml file into a Vault instance",
	Long:  ``,
	Args:  cobra.MinimumNArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		path := args[0]
		file := args[1]
		client, err := newVaultClient(cmd)
		if err != nil {
			return err
		}
		defer closeVaultClient(cmd, client)

		_, prefix, err := useMount(cmd, client, path)
		if err != nil {
			return err
		}

		plan, err := readPlan(cmd, file)
		if err != nil {
			return err
		}

		for _, s := range plan.Skipped {
			warn(cmd, "left out by the export, not imported: %s (%s)", s.Path, s.Reason)
		}

		// Validate every destination before writing anything, so a crafted
		// file is rejected as a whole instead of being partially imported.
		targets := make(map[string]map[string]interface{}, len(plan.Secrets))
		for path, value := range plan.Secrets {
			path = prefix + strings.TrimPrefix(path, "/")
			if err := vaultengine.ValidateSecretPath(path); err != nil {
				return fmt.Errorf("refusing to import: %w", err)
			}
			targets[path] = value
		}
		paths := make([]string, 0, len(targets))
		for path := range targets {
			paths = append(paths, path)
		}
		sort.Strings(paths)

		// OpenBao's KV v1 replaces a data key named "path" with the secret's
		// path; Vault keeps it. Medusa cannot tell the two apart, so such
		// secrets are refused for every KV v1 target, before any write.
		if client.EngineType() == vaultengine.KV1 {
			var affected []string
			for _, path := range paths {
				if vaultengine.WritesKey(targets[path], "path", plan.Legacy) {
					affected = append(affected, client.DisplayPath(path))
				}
			}
			if len(affected) > 0 {
				return fmt.Errorf("refusing to import: KV v1 cannot store a top-level key named \"path\" (OpenBao replaces it with the secret's path); affected secrets: %s", strings.Join(affected, ", "))
			}
		}

		// Legacy files carry nested values as a "json-object" string;
		// current files carry every value exactly as it is.
		write := client.WriteSecret
		if plan.Legacy {
			write = client.SecretWrite
		}

		// Write the parsed yaml to Vault using the Vault engine. A failed
		// write does not stop the others, but makes the import fail, so a
		// partial migration is never reported as a success. Every failed
		// path is listed.
		var failed []string
		for _, path := range paths {
			if err := write(path, targets[path]); err != nil {
				failed = append(failed, err.Error())
			}
		}
		if len(failed) > 0 {
			return fmt.Errorf("%d of %d secrets failed to import:\n  %s", len(failed), len(targets), strings.Join(failed, "\n  "))
		}

		return nil
	},
}

// readPlan reads an export file from a path or, for "-", from stdin, and
// decrypts it when --decrypt is set.
func readPlan(cmd *cobra.Command, file string) (*importer.Plan, error) {
	doDecrypt, _ := cmd.Flags().GetBool("decrypt")
	var data []byte
	var err error
	switch {
	case doDecrypt:
		data, err = decryptFileWithFlags(cmd, file)
	case file == "-":
		data, err = importer.ReadLimited(cmd.InOrStdin())
	default:
		data, err = importer.ReadFromFile(file)
	}
	if err != nil {
		return nil, err
	}
	// Without --decrypt, an encrypted file would be read as a legacy file
	// and its envelope imported as a secret.
	if !doDecrypt && encrypt.IsEnvelope(data) {
		return nil, errors.New("this file is an encrypted Medusa export: add --decrypt with --private-key and --verify-key")
	}
	return importer.Parse(data)
}
