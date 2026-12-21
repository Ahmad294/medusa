package cmd

import (
	"fmt"
	"strings"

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
			fmt.Println(err)
			return err
		}

		client.UseEngine(engine)
		client.SetEngineType(engineType)

		var parsedYaml importer.ParsedYaml

		if doDecrypt {
			// Decrypt the data before parsing
			decryptedData, err := decryptFileWithFlags(cmd, file)
			if err != nil {
				fmt.Println(err)
				return err
			}

			// Import and parse the data
			parsedYaml, err = importer.Import(decryptedData)
			if err != nil {
				fmt.Println(err)
				return err
			}
		} else {
			var data []byte

			if file == "-" {
				// Read unencrypted data from stdin
				data, err = importer.ReadLimited(cmd.InOrStdin())
				if err != nil {
					fmt.Println(err)
					return err
				}
			} else {
				// Read unencrypted data from file
				data, err = importer.ReadFromFile(file)
				if err != nil {
					fmt.Println(err)
					return err
				}
			}

			// Import and parse the data
			parsedYaml, err = importer.Import(data)
			if err != nil {
				fmt.Println(err)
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

		// Write the parsed yaml to Vault using the Vault engine
		for path, value := range targets {
			client.SecretWrite(path, value)
		}

		return nil
	},
}
