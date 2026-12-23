package cmd

import (
	"fmt"

	"github.com/manifoldco/promptui"
	"github.com/spf13/cobra"
)

func init() {
	rootCmd.AddCommand(deleteCmd)
	deleteCmd.PersistentFlags().StringP("engine-type", "m", "kv2", "Specify the secret engine type [kv1|kv2]")
	deleteCmd.PersistentFlags().BoolP("auto-approve", "y", false, "Skip interactive approval of plan before deletion")
}

var deleteCmd = &cobra.Command{
	Use:   "delete [vault path] [flags]",
	Short: "Recursively delete all secrets below the given path",
	Long:  ``,
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		path := args[0]
		engineType, _ := cmd.Flags().GetString("engine-type")
		isApproved, _ := cmd.Flags().GetBool("auto-approve")

		// Setup Vault client
		client, err := newVaultClient(cmd)
		if err != nil {
			return err
		}
		defer closeVaultClient(cmd, client)

		engine, path, err := client.MountpathSplitPrefix(path)
		if err != nil {
			return err
		}

		client.UseEngine(engine)
		client.SetEngineType(engineType)

		// Recursive delete
		secretPaths, err := client.CollectPaths(path)
		if err != nil {
			return err
		}

		// Print a list of all the secrets that will be deleted
		for _, key := range secretPaths {
			fmt.Printf("Deleting secret [%s%s]\n", engine, key)
		}

		// Prompt for confirmation
		if !isApproved {
			prompt := promptui.Prompt{
				Label:     fmt.Sprintf("Do you want to delete the %d secrets listed above? Only 'y' will be accepted to approve.", len(secretPaths)),
				IsConfirm: true,
			}

			result, err := prompt.Run()

			if err != nil {
				fmt.Printf("Aborting. No secrets got deleted\n")
			}

			if result == "y" {
				isApproved = true
			}
		}

		// Perform deletion of the secrets
		if isApproved {
			for i, key := range secretPaths {
				if _, err := client.SecretDelete(key); err != nil {
					return fmt.Errorf("deleted %d of %d secrets, then stopped: %w", i, len(secretPaths), err)
				}
			}
			fmt.Printf("The secrets has now been deleted\n")
		}

		return nil
	},
}
