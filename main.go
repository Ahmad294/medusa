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
	// On Ctrl+C or SIGTERM, delete temporary output files that may hold
	// plaintext secrets before exiting.
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-signals
		vaultengine.RemovePendingTempFiles()
		os.Exit(130)
	}()

	err := cmd.Execute()
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
}
