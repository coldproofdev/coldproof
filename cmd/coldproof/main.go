package main

import (
	"context"
	"errors"
	"os"
	"os/signal"
	"syscall"

	"github.com/coldproofdev/coldproof/internal/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := cli.NewRootCmd().ExecuteContext(ctx); err != nil {
		if errors.Is(err, cli.ErrIncompleteReport) {
			// The report was written, but a supporting lookup failed.
			os.Exit(2)
		}
		os.Exit(1)
	}
}
