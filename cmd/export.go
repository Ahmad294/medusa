package cmd

import (
	"errors"
	"fmt"
	"strings"

	"github.com/jonasvinther/medusa/pkg/vaultengine"

	"github.com/spf13/cobra"
)

func init() {
	rootCmd.AddCommand(exportCmd)
	exportCmd.PersistentFlags().StringP("format", "f", "yaml", "Specify the export format [yaml|json]")
	exportCmd.PersistentFlags().StringP("output", "o", "", "Write to file instead of stdout")
	exportCmd.PersistentFlags().BoolP("encrypt", "e", false, "Encrypt the exported Vault data")
	addEncryptFlags(exportCmd)
	addEngineTypeFlag(exportCmd)
	exportCmd.PersistentFlags().BoolP("display-keys-only", "", false, "Display only keys of secrets but not their values")
}

var exportCmd = &cobra.Command{
	Use:   "export [vault path]",
	Short: "Export Vault secrets as yaml",
	Long:  ``,
	Args:  cobra.MinimumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		path := args[0]
		if strings.Trim(path, "/") == "" {
			return errors.New("no path given")
		}
		doEncrypt, _ := cmd.Flags().GetBool("encrypt")
		exportFormat, _ := cmd.Flags().GetString("format")
		output, _ := cmd.Flags().GetString("output")
		keysOnly, _ := cmd.Flags().GetBool("display-keys-only")

		client, err := newVaultClient(cmd)
		if err != nil {
			return err
		}
		defer closeVaultClient(cmd, client)

		engine, path, err := useMount(cmd, client, path)
		if err != nil {
			return err
		}

		exportData, err := client.FolderExport(path)
		var listErr *vaultengine.ListError
		switch {
		case errors.Is(err, vaultengine.ErrNoKeys):
			// Not a folder: export it as a single secret, if it is one.
			exportData, err = client.SecretExport(path)
		case errors.As(err, &listErr) && vaultengine.IsForbidden(listErr.Err):
			// A token may read a single secret without being allowed to
			// list it. If that fails too, the listing error is the answer.
			if single, singleErr := client.SecretExport(path); singleErr == nil {
				exportData, err = single, nil
			}
		case err == nil:
			// A path can be a folder and a secret at the same time.
			err = client.AddSecretAtFolderPath(exportData, path, cmd.ErrOrStderr())
		}
		if err != nil {
			return err
		}

		if keysOnly {
			removeValues(exportData)
		}

		// Convert export to json or yaml
		var data []byte
		switch exportFormat {
		case "json":
			data, err = vaultengine.ConvertToJSON(exportData)
		case "yaml":
			data, err = vaultengine.ConvertToYaml(exportData)
		default:
			err = fmt.Errorf("invalid export format %q: available formats are yaml and json", exportFormat)
		}

		if err != nil {
			return err
		}

		if doEncrypt {
			encrypted, err := encryptWithFlags(cmd, data, vaultSource(client.Address(), engine, path))
			if err != nil {
				return err
			}

			if output == "" {
				fmt.Print(string(encrypted))
			} else {
				err = vaultengine.WriteToFile(output, encrypted)
				if err != nil {
					return err
				}
			}
		} else {
			if output == "" {
				fmt.Println(string(data))
			} else {
				err = vaultengine.WriteToFile(output, data)
				if err != nil {
					return err
				}
			}
		}

		return nil
	},
}

// removeValues replaces every secret value with a mask, keeping only the
// folder and key structure. Any value that is not a folder is masked,
// whatever its type: an unexpected type must never end up printed.
func removeValues(exportData vaultengine.Folder) {
	for k, v := range exportData {
		switch r := v.(type) {
		case vaultengine.Folder:
			removeValues(r)
		case map[string]interface{}:
			removeValues(r)
		default:
			exportData[k] = "********"
		}
	}
}
