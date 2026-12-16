// Command apifuzz fuzzes HTTP APIs described by OpenAPI documents.
package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

// version is the CLI version. Override at build time with:
//
//	go build -ldflags '-X main.version=1.2.3' ./cmd/apifuzz
var version = "0.1.0"

// exitError carries an explicit process exit code through cobra's error
// handling. The wrapped error is printed by cobra like any other error.
type exitError struct {
	code int
	err  error
}

func (e *exitError) Error() string { return e.err.Error() }
func (e *exitError) Unwrap() error { return e.err }

func main() {
	if err := newRootCmd().Execute(); err != nil {
		var ee *exitError
		if errors.As(err, &ee) {
			os.Exit(ee.code)
		}
		os.Exit(1)
	}
}

func newRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:           "apifuzz",
		Short:         "OpenAPI-driven HTTP fuzzer",
		Long:          "apifuzz generates hostile requests from an OpenAPI document, sends them\nto a live target, and writes JSON/HTML reports of errors, latency and memory.",
		Version:       version,
		SilenceUsage:  true,
		SilenceErrors: false,
	}
	root.AddCommand(newRunCmd(), newReplayCmd(), newListCmd(), newTCPCmd(), newVersionCmd())
	return root
}

func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print the apifuzz version",
		Args:  cobra.NoArgs,
		Run: func(cmd *cobra.Command, _ []string) {
			fmt.Fprintf(cmd.OutOrStdout(), "apifuzz version %s\n", version)
		},
	}
}
