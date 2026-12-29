package cmd

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/hashicorp/vault/api"
	"github.com/jonasvinther/medusa/pkg/importer"
	"github.com/jonasvinther/medusa/pkg/vaultengine"

	"github.com/spf13/cobra"
)

func init() {
	rootCmd.AddCommand(importCmd)
	importCmd.PersistentFlags().BoolP("decrypt", "d", false, "Decrypt the Vault data before importing")
	addDecryptFlags(importCmd)
	importCmd.PersistentFlags().StringP("engine-type", "m", "kv2", "Specify the secret engine type [kv1|kv2]")
}

var importCmd = &cobra.Command{
	Use:   "import [vault path] ['file' to import | '-' read from stdin]",
	Short: "Import a yaml file into a Vault instance",
	Long:  ``,
	Args:  cobra.MinimumNArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		path := args[0]
		file := args[1]
		engineType, _ := cmd.Flags().GetString("engine-type")
		doDecrypt, _ := cmd.Flags().GetBool("decrypt")

		client, err := newVaultClient(cmd)
		if err != nil {
			return err
		}
		defer closeVaultClient(cmd, client)

		engine, prefix, err := client.MountpathSplitPrefix(path)
		if err != nil {
			return err
		}

		client.UseEngine(engine)
		client.SetEngineType(engineType)

		var parsedYaml importer.ParsedYaml

		if doDecrypt {
			// Decrypt the data before parsing
			decryptedData, err := decryptFileWithFlags(cmd, file)
			if err != nil {
				return err
			}

			// Import and parse the data
			parsedYaml, err = importer.Import(decryptedData)
			if err != nil {
				return err
			}
		} else {
			var data []byte

			if file == "-" {
				// Read unencrypted data from stdin
				data, err = importer.ReadLimited(cmd.InOrStdin())
				if err != nil {
					return err
				}
			} else {
				// Read unencrypted data from file
				data, err = importer.ReadFromFile(file)
				if err != nil {
					return err
				}
			}

			// Import and parse the data
			parsedYaml, err = importer.Import(data)
			if err != nil {
				return err
			}
		}

		// Validate every destination before writing anything, so a crafted
		// file is rejected as a whole instead of being partially imported.
		targets := make(map[string]map[string]interface{}, len(parsedYaml))
		for path, value := range parsedYaml {
			path = prefix + strings.TrimPrefix(path, "/")
			if err := vaultengine.ValidateSecretPath(path); err != nil {
				return fmt.Errorf("refusing to import: %w", err)
			}
			targets[path] = value
		}

		// Write the parsed yaml to Vault using the Vault engine. A failed
		// write does not stop the others, but makes the import fail, so a
		// partial migration is never reported as a success. Every failed
		// path is listed.
		var failed []string
		for path, value := range targets {
			if err := client.SecretWrite(path, value); err != nil {
				// One line per path, as export lists them: the path and the
				// server's answer. Other errors, such as an invalid
				// json-object entry, already name the path.
				var respErr *api.ResponseError
				if errors.As(err, &respErr) {
					failed = append(failed, client.DisplayPath(path)+": "+vaultengine.DescribeError(err))
				} else {
					failed = append(failed, vaultengine.DescribeError(err))
				}
			}
		}
		if len(failed) > 0 {
			sort.Strings(failed)
			return fmt.Errorf("%d of %d secrets failed to import:\n  %s", len(failed), len(targets), strings.Join(failed, "\n  "))
		}

		return nil
	},
}
