package main

import (
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/jonasvinther/medusa/cmd"
	"github.com/jonasvinther/medusa/pkg/vaultengine"
)

func main() {
	// On Ctrl+C or SIGTERM, revoke the Kubernetes login token and delete
	// temporary output files that may hold plaintext secrets before exiting.
	// Deferred calls do not run on os.Exit, so this cleanup is explicit.
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-signals
		cmd.Cleanup()
		vaultengine.RemovePendingTempFiles()
		os.Exit(130)
	}()

	err := cmd.Execute()
	if err != nil {
		// Errors go to stderr, so stdout only ever carries exported data.
		fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(1)
	}
}
