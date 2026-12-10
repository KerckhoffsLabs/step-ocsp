package main

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/spf13/cobra"
)

// exitCode is a subcommand's non-zero exit status, carried through cobra.
type exitCode int

func (e exitCode) Error() string { return fmt.Sprintf("exit status %d", int(e)) }

// status turns a subcommand's exit status into what its RunE returns.
func status(code int) error {
	if code == 0 {
		return nil
	}
	return exitCode(code)
}

// run parses the command line (without the program name) and runs the
// subcommand, returning the process's exit status: the subcommand's own, or 2
// for a usage error. stdout receives the bootstrap log; help and usage errors
// go to stderr.
func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	var cfgPath string
	root := &cobra.Command{
		Use:   "step-ocsp",
		Short: "OCSP responder for step-ca",
		Long: `step-ocsp answers OCSP requests for a step-ca intermediate from step-ca's
PostgreSQL database, signing with a key held in a KMS. It reads one YAML config.`,
		Args: cobra.NoArgs,
		// Without a subcommand there is nothing to do: a usage error, so a
		// container whose command lost its subcommand doesn't exit 0.
		RunE: func(cmd *cobra.Command, _ []string) error {
			_ = cmd.Help()
			return exitCode(2)
		},
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.PersistentFlags().StringVarP(&cfgPath, "config", "c", "config.yaml", "path to the YAML config")
	root.AddCommand(&cobra.Command{
		Use:   "run",
		Short: "Serve OCSP requests",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return status(serve(cmd.Context(), cfgPath, stdout))
		},
	})
	root.SetArgs(args)
	root.SetOut(stderr)
	root.SetErr(stderr)
	root.CompletionOptions.DisableDefaultCmd = true

	err := root.ExecuteContext(ctx)
	var code exitCode
	switch {
	case err == nil:
		return 0
	case errors.As(err, &code):
		return int(code)
	default: // unknown subcommand or flag, stray argument
		_, _ = fmt.Fprintf(stderr, "Error: %v\nRun 'step-ocsp --help' for usage.\n", err)
		return 2
	}
}
