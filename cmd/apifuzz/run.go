package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"apifuzz/internal/analyzer"
	"apifuzz/internal/generator"
	"apifuzz/internal/model"
	"apifuzz/internal/monitor"
	"apifuzz/internal/report"
	"apifuzz/internal/runner"
	"apifuzz/internal/spec"

	"github.com/spf13/cobra"
)

// runOptions holds every flag of the run command.
type runOptions struct {
	specPath       string
	target         string
	concurrency    int
	rate           float64
	timeout        time.Duration
	duration       time.Duration
	seed           uint64
	outDir         string
	categories     string
	endpointFilter string
	watchContainer string
	watchPID       int
	memInterval    time.Duration
	latencyK       float64
	failOn         string
	quiet          bool
}

func newRunCmd() *cobra.Command {
	var o runOptions

	cmd := &cobra.Command{
		Use:   "run",
		Short: "Generate cases from a spec and fuzz a target",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runFuzz(cmd, o)
		},
	}

	flags := cmd.Flags()
	flags.StringVar(&o.specPath, "spec", "", "path to the OpenAPI spec (YAML or JSON, required)")
	flags.StringVar(&o.target, "target", "http://localhost:8080", "target base URL")
	flags.IntVar(&o.concurrency, "concurrency", 50, "number of concurrent workers")
	flags.Float64Var(&o.rate, "rate", 0, "max requests per second (0 = unlimited)")
	flags.DurationVar(&o.timeout, "timeout", 2*time.Second, "per-request timeout")
	flags.DurationVar(&o.duration, "duration", 0, "total run duration; 0 = send each case once")
	flags.Uint64Var(&o.seed, "seed", 0, "generation seed; 0 = derive from the clock and print it")
	flags.StringVar(&o.outDir, "out", "reports", "output directory for report.json and report.html")
	flags.StringVar(&o.categories, "categories", categoryList(), "comma-separated categories (or all)")
	flags.StringVar(&o.endpointFilter, "endpoint", "", "only fuzz endpoints whose key contains this substring")
	flags.StringVar(&o.watchContainer, "watch-container", "", "Docker container to sample memory from")
	flags.IntVar(&o.watchPID, "watch-pid", 0, "local process ID to sample memory from")
	flags.DurationVar(&o.memInterval, "mem-interval", 500*time.Millisecond, "memory sampling interval")
	flags.Float64Var(&o.latencyK, "latency-k", 3, "latency spike threshold: p95 * k")
	flags.StringVar(&o.failOn, "fail-on", "none", "exit 2 if an anomaly at or above this severity exists (none|low|medium|high|critical)")
	flags.BoolVar(&o.quiet, "quiet", false, "disable live progress output")

	_ = cmd.MarkFlagRequired("spec")
	return cmd
}

func runFuzz(cmd *cobra.Command, o runOptions) error {
	stdout := cmd.OutOrStdout()
	stderr := cmd.ErrOrStderr()

	if err := validateRunOptions(o); err != nil {
		return err
	}
	categories, err := parseCategories(o.categories)
	if err != nil {
		return err
	}
	failSeverity, failEnabled, err := parseFailOn(o.failOn)
	if err != nil {
		return err
	}

	seed := o.seed
	derivedSeed := false
	if seed == 0 {
		seed = uint64(time.Now().UnixNano())
		derivedSeed = true
	}

	endpoints, err := spec.Load(o.specPath)
	if err != nil {
		return err
	}
	endpoints = filterEndpoints(endpoints, o.endpointFilter)
	if len(endpoints) == 0 {
		return fmt.Errorf("no endpoints in %s match --endpoint %q", o.specPath, o.endpointFilter)
	}

	cases := generator.GenerateAll(endpoints, seed)
	cases = filterCases(cases, categories, o.endpointFilter)
	if len(cases) == 0 {
		return fmt.Errorf("no fuzz cases selected for categories %q", o.categories)
	}

	watcher, sampler, err := newWatcher(o)
	if err != nil {
		return err
	}
	printPlan(stdout, o.specPath, o.target, seed, derivedSeed, endpoints, cases, o.endpointFilter, watcher)

	ctx, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignals()

	var recorder *monitor.Recorder
	if sampler != nil {
		recorder = monitor.Start(ctx, sampler, o.memInterval)
	}

	prog := newProgress(stderr, o.quiet)
	prog.start()

	cfg := model.RunConfig{
		Target:      o.target,
		Concurrency: o.concurrency,
		Rate:        o.rate,
		Timeout:     o.timeout,
		Duration:    o.duration,
		Seed:        seed,
	}
	startedAt := time.Now()
	results := runner.New(cfg).Run(ctx, cases, prog.onResult)
	prog.stop()
	finishedAt := time.Now()
	interrupted := ctx.Err() != nil

	var mem []model.MemSample
	if recorder != nil {
		mem = recorder.Stop()
		if n := recorder.Errors(); n > 0 {
			fmt.Fprintf(stderr, "warning: %d memory sample(s) failed: %v\n", n, recorder.LastError())
		}
	}
	if interrupted {
		fmt.Fprintln(stderr, "interrupted: writing partial report")
	}

	meta := model.Report{
		Tool:        "apifuzz",
		Version:     version,
		StartedAt:   startedAt,
		FinishedAt:  finishedAt,
		Target:      o.target,
		SpecPath:    o.specPath,
		Seed:        seed,
		Concurrency: o.concurrency,
	}
	opts := analyzer.DefaultOptions()
	opts.LatencyK = o.latencyK
	rep := analyzer.Build(results, mem, meta, opts)

	files, writeErr := report.WriteAll(rep, o.outDir)
	printSummary(stdout, rep, files)
	if writeErr != nil {
		return fmt.Errorf("write report: %w", writeErr)
	}

	return failOnError(rep.Anomalies, failSeverity, failEnabled)
}

// failOnError maps detected anomalies to an exit error: when the check is
// enabled and at least one anomaly meets or exceeds threshold, it returns an
// *exitError with code 2.
func failOnError(anomalies []model.Anomaly, threshold model.Severity, enabled bool) error {
	if !enabled {
		return nil
	}
	n := countAtOrAbove(anomalies, threshold)
	if n > 0 {
		return &exitError{
			code: 2,
			err:  fmt.Errorf("%d anomaly(ies) at or above severity %s", n, threshold),
		}
	}
	return nil
}

// validateRunOptions rejects nonsensical flag combinations before any work.
func validateRunOptions(o runOptions) error {
	switch {
	case o.specPath == "":
		return fmt.Errorf("--spec is required")
	case o.concurrency < 1:
		return fmt.Errorf("--concurrency must be at least 1")
	case o.rate < 0:
		return fmt.Errorf("--rate must not be negative")
	case o.timeout <= 0:
		return fmt.Errorf("--timeout must be positive")
	case o.duration < 0:
		return fmt.Errorf("--duration must not be negative")
	case o.memInterval <= 0:
		return fmt.Errorf("--mem-interval must be positive")
	case o.latencyK <= 0:
		return fmt.Errorf("--latency-k must be positive")
	case o.watchPID < 0:
		return fmt.Errorf("--watch-pid must not be negative")
	case o.watchContainer != "" && o.watchPID > 0:
		return fmt.Errorf("--watch-container and --watch-pid are mutually exclusive")
	}
	return nil
}

// newWatcher turns the watch flags into a monitor sampler plus a description
// for the plan summary. Both return values are empty when monitoring is off.
func newWatcher(o runOptions) (description string, sampler monitor.Sampler, err error) {
	switch {
	case o.watchContainer != "":
		return fmt.Sprintf("docker container %s every %s", o.watchContainer, o.memInterval),
			monitor.Docker{Container: o.watchContainer}, nil
	case o.watchPID > 0:
		return fmt.Sprintf("pid %d every %s", o.watchPID, o.memInterval),
			monitor.Proc{PID: o.watchPID}, nil
	default:
		return "", nil, nil
	}
}
