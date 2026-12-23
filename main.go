package main

import (
	"log/slog"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"

	"github.com/praetorian-inc/aurelian/cmd"
	"github.com/praetorian-inc/aurelian/pkg/store"

	// Import all modules to trigger init() registration
	_ "github.com/praetorian-inc/aurelian/pkg/modules/aws/recon"

	// Import analyze modules to trigger init() registration
	_ "github.com/praetorian-inc/aurelian/pkg/modules/aws/analyze"

	// Import enrichers to trigger init() registration
	_ "github.com/praetorian-inc/aurelian/pkg/modules/aws/enrichers"

	// Import Azure modules to trigger init() registration
	_ "github.com/praetorian-inc/aurelian/pkg/modules/azure/recon"
)

func main() {
	debug.SetMaxThreads(20000)
	os.Exit(run())
}

// run deletes the files of the disk-backed store when the command ends, also after
// an error or an interrupt.
func run() int {
	defer closeCache()

	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	go func() {
		sig := <-signals
		closeCache()
		code := 1
		if number, ok := sig.(syscall.Signal); ok {
			code = 128 + int(number)
		}
		os.Exit(code)
	}()

	if err := cmd.Execute(); err != nil {
		return 1
	}
	return 0
}

func closeCache() {
	if err := store.CloseCache(); err != nil {
		slog.Warn("could not delete the temporary cache", "error", err)
	}
}
