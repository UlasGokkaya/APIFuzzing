package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"apifuzz/internal/generator"
	"apifuzz/internal/model"
	"apifuzz/internal/runner"
	"apifuzz/internal/spec"

	"github.com/spf13/cobra"
)

// replayBodyLimit caps how much of the response is printed by replay.
const replayBodyLimit = 2 << 10 // 2 KiB

type replayOptions struct {
	specPath string
	target   string
	seed     uint64
	caseID   string
	timeout  time.Duration
	verbose  bool
}

func newReplayCmd() *cobra.Command {
	var o replayOptions

	cmd := &cobra.Command{
		Use:   "replay",
		Short: "Send one generated case once",
		Long: "Regenerates cases with the given seed, looks up --case, and sends it\n" +
			"once. This is the command embedded in report reproduce fields.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runReplay(cmd, o)
		},
	}

	flags := cmd.Flags()
	flags.StringVar(&o.specPath, "spec", "", "path to the OpenAPI spec (required)")
	flags.StringVar(&o.target, "target", "http://localhost:8080", "target base URL")
	flags.Uint64Var(&o.seed, "seed", 0, "generation seed used for the original run")
	flags.StringVar(&o.caseID, "case", "", "case ID to replay (required)")
	flags.DurationVar(&o.timeout, "timeout", 5*time.Second, "per-request timeout")
	flags.BoolVarP(&o.verbose, "verbose", "v", false, "print the request and response body (up to 2KB)")

	_ = cmd.MarkFlagRequired("spec")
	_ = cmd.MarkFlagRequired("case")
	return cmd
}

func runReplay(cmd *cobra.Command, o replayOptions) error {
	out := cmd.OutOrStdout()

	switch {
	case o.specPath == "":
		return fmt.Errorf("--spec is required")
	case o.timeout <= 0:
		return fmt.Errorf("--timeout must be positive")
	}

	endpoints, err := spec.Load(o.specPath)
	if err != nil {
		return err
	}
	cases := generator.GenerateAll(endpoints, o.seed)

	c, ok := findCase(cases, o.caseID)
	if !ok {
		closeIDs := closeCaseIDs(cases, o.caseID, 10)
		if len(closeIDs) > 0 {
			return fmt.Errorf("case %q not found; close IDs with the same endpoint: %s", o.caseID, strings.Join(closeIDs, ", "))
		}
		return fmt.Errorf("case %q not found (seed %d); use 'apifuzz list --spec %s --seed %d' to list case IDs",
			o.caseID, o.seed, o.specPath, o.seed)
	}

	ctx, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignals()
	ctx, cancel := context.WithTimeout(ctx, o.timeout)
	defer cancel()

	req, err := runner.BuildRequest(ctx, o.target, c)
	if err != nil {
		return fmt.Errorf("build request for case %q: %w", c.ID, err)
	}

	if o.verbose {
		printRequest(out, req, c)
	}

	client := runner.NewClient(model.RunConfig{Concurrency: 1, Timeout: o.timeout})
	started := time.Now()
	resp, err := client.Do(req)
	latency := time.Since(started)
	if err != nil {
		return fmt.Errorf("send %s %s: %w", req.Method, req.URL.String(), err)
	}
	defer resp.Body.Close()

	body, readErr := io.ReadAll(io.LimitReader(resp.Body, replayBodyLimit))
	statusText := http.StatusText(resp.StatusCode)
	fmt.Fprintf(out, "method:  %s\n", req.Method)
	fmt.Fprintf(out, "url:     %s\n", req.URL.String())
	fmt.Fprintf(out, "status:  %d %s\n", resp.StatusCode, statusText)
	fmt.Fprintf(out, "latency: %s\n", formatDur(latency))
	fmt.Fprintf(out, "body:\n%s\n", snippetBytes(body, replayBodyLimit))
	if readErr != nil {
		return fmt.Errorf("read response body: %w", readErr)
	}
	return nil
}

// printRequest dumps the request that was built, with bodies capped at 2 KiB.
func printRequest(w io.Writer, req *http.Request, c model.FuzzCase) {
	fmt.Fprintf(w, "request:\n  %s %s\n", req.Method, req.URL.String())
	for _, name := range sortedStringKeys(req.Header) {
		fmt.Fprintf(w, "  %s: %s\n", name, strings.Join(req.Header.Values(name), ", "))
	}
	if len(c.Body) > 0 {
		fmt.Fprintf(w, "  body:\n%s\n", snippetBytes(c.Body, replayBodyLimit))
	}
}

// snippetBytes renders up to limit bytes as text, marking truncation.
func snippetBytes(b []byte, limit int) string {
	if len(b) == 0 {
		return "(empty)"
	}
	if limit > 0 && len(b) > limit {
		return string(b[:limit]) + "\n... (truncated)"
	}
	return string(b)
}
