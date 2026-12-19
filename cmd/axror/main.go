// Command axror is a Linux server administration and developer CLI.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/axrorback/server-setup/internal/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := cli.Execute(ctx)
	stop()
	os.Exit(code)
}
