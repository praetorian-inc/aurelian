package main

import (
	"log/slog"
	"os"
	"os/signal"
	"runtime/debug"
	"sync"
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
	// Whoever ends the program first keeps this lock, so that the other one waits
	// for the exit and does not change the exit code.
	var ending sync.Mutex
	defer func() {
		ending.Lock()
		closeCache()
	}()

	signals := make(chan os.Signal, 1)
	for _, sig := range []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGHUP} {
		// nohup and background jobs of scripts ignore some signals. Keep that.
		if !signal.Ignored(sig) {
			signal.Notify(signals, sig)
		}
	}
	go func() {
		sig := <-signals
		ending.Lock()
		store.StopCache()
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
