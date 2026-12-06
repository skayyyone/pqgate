// Command pqgate finds quantum-vulnerable cryptography and gates it in CI.
package main

import (
	"context"
	"os"
	"os/signal"

	"github.com/skayyyone/pqgate/internal/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := cli.Execute(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}
