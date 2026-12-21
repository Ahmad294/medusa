package cmd

import (
	"fmt"
	"path/filepath"

	"github.com/jonasvinther/medusa/pkg/importer"
	"github.com/jonasvinther/medusa/pkg/vaultengine"
	"github.com/spf13/cobra"
)

func init() {
	rootCmd.AddCommand(encryptCmd)
	encryptCmd.PersistentFlags().StringP("output", "o", "", "Write to file instead of stdout")
	addEncryptFlags(encryptCmd)
}

var encryptCmd = &cobra.Command{
	Use:   "encrypt [file path] [flags]",
	Short: "Encrypt and sign a Vault export file onto stdout or to an output file",
	Long:  ``,
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		file := args[0]
		output, _ := cmd.Flags().GetString("output")

		data, err := importer.ReadFromFile(file)
		if err != nil {
			return err
		}

		encrypted, err := encryptWithFlags(cmd, data, "file "+filepath.Base(file))
		if err != nil {
			return err
		}

		if output == "" {
			fmt.Fprint(cmd.OutOrStdout(), string(encrypted))
			return nil
		}
		return vaultengine.WriteToFile(output, encrypted)
	},
}
