package cmd

import (
	"errors"
	"fmt"
	"strings"

	"github.com/jonasvinther/medusa/pkg/exportfile"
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

		// Check the format before reading any secret.
		if exportFormat != "yaml" && exportFormat != "json" {
			return fmt.Errorf("invalid export format %q: available formats are yaml and json", exportFormat)
		}

		client, err := newVaultClient(cmd)
		if err != nil {
			return err
		}
		defer closeVaultClient(cmd, client)

		engine, path, err := useMount(cmd, client, path)
		if err != nil {
			return err
		}

		doc, err := client.Export(path)
		var readErrs vaultengine.ReadErrors
		if errors.As(err, &readErrs) {
			return fmt.Errorf("nothing was exported: %w", err)
		}
		if err != nil {
			return err
		}

		// Secrets left out are reported, so nothing disappears silently.
		for _, s := range doc.Skipped {
			warn(cmd, "not exported: %s (%s); it is listed under \"skipped\" in the export", client.DisplayPath(s.Path), s.Reason)
		}

		if keysOnly {
			maskValues(doc)
		}

		data, err := exportfile.Marshal(doc, exportFormat)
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
				fmt.Print(string(data))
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

// maskValues replaces every secret value with a mask, keeping only the
// paths and the key structure. Any value that is not a nested object is
// masked, whatever its type: an unexpected type must never end up printed.
func maskValues(doc *exportfile.Document) {
	for _, s := range doc.Secrets {
		maskMap(s.Data)
		// Custom metadata is not secret data, but it can hold notes that
		// are just as sensitive: hide its values too.
		if s.Metadata != nil {
			for k := range s.Metadata.CustomMetadata {
				s.Metadata.CustomMetadata[k] = "********"
			}
		}
	}
}

func maskMap(m map[string]interface{}) {
	for k, v := range m {
		if nested, ok := v.(map[string]interface{}); ok {
			maskMap(nested)
			continue
		}
		m[k] = "********"
	}
}
