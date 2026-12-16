package main

import (
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"apifuzz/internal/analyzer"
	"apifuzz/internal/model"
	"apifuzz/internal/report"
	"apifuzz/internal/tcpfuzz"

	"github.com/spf13/cobra"
)

const tcpReplayDumpLimit = 256

func newTCPCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "tcp",
		Short: "Fuzz binary TCP protocols described by a frame template",
		Long:  "Generate hostile binary frames from a JSON protocol template, send them\nto a TCP target, and write JSON/HTML reports.",
	}
	cmd.AddCommand(newTCPRunCmd(), newTCPReplayCmd(), newTCPListCmd())
	return cmd
}

// tcpRunOptions holds every flag of 'apifuzz tcp run'.
type tcpRunOptions struct {
	templatePath string
	target       string
	concurrency  int
	rate         float64
	timeout      time.Duration
	duration     time.Duration
	seed         uint64
	categories   string
	outDir       string
	failOn       string
	quiet        bool
}

func newTCPRunCmd() *cobra.Command {
	var o tcpRunOptions

	cmd := &cobra.Command{
		Use:   "run",
		Short: "Generate TCP frames from a template and fuzz a target",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runTCPFuzz(cmd, o)
		},
	}

	flags := cmd.Flags()
	flags.StringVar(&o.templatePath, "template", "", "path to the protocol template JSON (required)")
	flags.StringVar(&o.target, "target", "127.0.0.1:9090", "target host:port")
	flags.IntVar(&o.concurrency, "concurrency", 20, "number of concurrent workers")
	flags.Float64Var(&o.rate, "rate", 0, "max requests per second (0 = unlimited)")
	flags.DurationVar(&o.timeout, "timeout", time.Second, "per-request timeout")
	flags.DurationVar(&o.duration, "duration", 0, "total run duration; 0 = send each case once")
	flags.Uint64Var(&o.seed, "seed", 0, "generation seed; 0 = derive from the clock and print it")
	flags.StringVar(&o.categories, "categories", categoryList(), "comma-separated categories (or all)")
	flags.StringVar(&o.outDir, "out", "reports/tcp", "output directory for report.json and report.html")
	flags.StringVar(&o.failOn, "fail-on", "none", "exit 2 if an anomaly at or above this severity exists (none|low|medium|high|critical)")
	flags.BoolVar(&o.quiet, "quiet", false, "disable live progress output")

	_ = cmd.MarkFlagRequired("template")
	return cmd
}

func validateTCPRunOptions(o tcpRunOptions) error {
	switch {
	case o.templatePath == "":
		return fmt.Errorf("--template is required")
	case o.target == "":
		return fmt.Errorf("--target is required")
	case o.concurrency < 1:
		return fmt.Errorf("--concurrency must be at least 1")
	case o.rate < 0:
		return fmt.Errorf("--rate must not be negative")
	case o.timeout <= 0:
		return fmt.Errorf("--timeout must be positive")
	case o.duration < 0:
		return fmt.Errorf("--duration must not be negative")
	}
	return nil
}

func runTCPFuzz(cmd *cobra.Command, o tcpRunOptions) error {
	stdout := cmd.OutOrStdout()
	stderr := cmd.ErrOrStderr()

	if err := validateTCPRunOptions(o); err != nil {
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

	tmpl, err := tcpfuzz.LoadTemplate(o.templatePath)
	if err != nil {
		return err
	}
	cases := tcpfuzz.Mutate(tmpl, seed)
	cases = filterCases(cases, categories, "")
	if len(cases) == 0 {
		return fmt.Errorf("no fuzz cases selected for categories %q", o.categories)
	}

	printTCPPlan(stdout, o.templatePath, o.target, tmpl, seed, derivedSeed, cases)

	ctx, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignals()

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
	results := tcpfuzz.Run(ctx, o.target, cases, cfg, tmpl.Response, prog.onResult)
	prog.stop()
	finishedAt := time.Now()
	interrupted := ctx.Err() != nil
	if interrupted {
		fmt.Fprintln(stderr, "interrupted: writing partial report")
	}

	meta := model.Report{
		Tool:        "apifuzz",
		Version:     version,
		StartedAt:   startedAt,
		FinishedAt:  finishedAt,
		Target:      "tcp://" + o.target,
		SpecPath:    o.templatePath,
		Seed:        seed,
		Concurrency: o.concurrency,
	}
	rep := analyzer.Build(results, nil, meta, analyzer.DefaultOptions())
	rewriteTCPReproduce(rep, o.templatePath, o.target, seed)

	files, writeErr := report.WriteAll(rep, o.outDir)
	printSummary(stdout, rep, files)
	if writeErr != nil {
		return fmt.Errorf("write report: %w", writeErr)
	}

	return failOnError(rep.Anomalies, failSeverity, failEnabled)
}

// tcpReproduceCommand builds the replay command embedded in TCP anomalies.
func tcpReproduceCommand(templatePath, target string, seed uint64, caseID string) string {
	return fmt.Sprintf("apifuzz tcp replay --template %s --target %s --seed %d --case '%s'",
		templatePath, target, seed, caseID)
}

// rewriteTCPReproduce replaces analyzer's HTTP reproduce commands with tcp
// replay commands for every anomaly in rep.
func rewriteTCPReproduce(rep *model.Report, templatePath, target string, seed uint64) {
	if rep == nil {
		return
	}
	for i := range rep.Anomalies {
		rep.Anomalies[i].Reproduce = tcpReproduceCommand(templatePath, target, seed, rep.Anomalies[i].CaseID)
	}
}

func printTCPPlan(w io.Writer, templatePath, target string, tmpl *tcpfuzz.Template, seed uint64, derivedSeed bool, cases []model.FuzzCase) {
	fmt.Fprintf(w, "apifuzz %s tcp run\n", version)
	fmt.Fprintf(w, "  template: %s\n", templatePath)
	fmt.Fprintf(w, "  target:   tcp://%s\n", target)
	if derivedSeed {
		fmt.Fprintf(w, "  seed:     %d (derived from time; pass --seed %d to reproduce)\n", seed, seed)
	} else {
		fmt.Fprintf(w, "  seed:     %d\n", seed)
	}
	fmt.Fprintf(w, "  plan:     %d case(s) for protocol %q\n", len(cases), tmpl.Name)

	byCategory := make(map[model.Category]int, len(allCategories))
	for _, c := range cases {
		byCategory[c.Category]++
	}
	tw := tabwriter.NewWriter(w, 0, 8, 2, ' ', 0)
	fmt.Fprintln(tw, "  CATEGORY\tCASES")
	for _, cat := range allCategories {
		if n := byCategory[cat]; n > 0 {
			fmt.Fprintf(tw, "  %s\t%d\n", cat, n)
		}
	}
	_ = tw.Flush()
	fmt.Fprintln(w)
}

type tcpReplayOptions struct {
	templatePath string
	target       string
	seed         uint64
	caseID       string
	timeout      time.Duration
	verbose      bool
}

func newTCPReplayCmd() *cobra.Command {
	var o tcpReplayOptions

	cmd := &cobra.Command{
		Use:   "replay",
		Short: "Send one generated TCP frame once",
		Long: "Regenerates TCP cases with the given seed, looks up --case, and sends\n" +
			"it once. This is the command embedded in TCP report reproduce fields.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runTCPReplay(cmd, o)
		},
	}

	flags := cmd.Flags()
	flags.StringVar(&o.templatePath, "template", "", "path to the protocol template JSON (required)")
	flags.StringVar(&o.target, "target", "127.0.0.1:9090", "target host:port")
	flags.Uint64Var(&o.seed, "seed", 0, "generation seed used for the original run")
	flags.StringVar(&o.caseID, "case", "", "case ID to replay (required)")
	flags.DurationVar(&o.timeout, "timeout", 2*time.Second, "per-request timeout")
	flags.BoolVarP(&o.verbose, "verbose", "v", false, "print case metadata and error details")

	_ = cmd.MarkFlagRequired("template")
	_ = cmd.MarkFlagRequired("case")
	return cmd
}

func validateTCPReplayOptions(o tcpReplayOptions) error {
	switch {
	case o.templatePath == "":
		return fmt.Errorf("--template is required")
	case o.target == "":
		return fmt.Errorf("--target is required")
	case o.caseID == "":
		return fmt.Errorf("--case is required")
	case o.timeout <= 0:
		return fmt.Errorf("--timeout must be positive")
	}
	return nil
}

func runTCPReplay(cmd *cobra.Command, o tcpReplayOptions) error {
	out := cmd.OutOrStdout()

	if err := validateTCPReplayOptions(o); err != nil {
		return err
	}

	tmpl, err := tcpfuzz.LoadTemplate(o.templatePath)
	if err != nil {
		return err
	}
	cases := tcpfuzz.Mutate(tmpl, o.seed)
	c, ok := findCase(cases, o.caseID)
	if !ok {
		closeIDs := closeCaseIDs(cases, o.caseID, 10)
		if len(closeIDs) > 0 {
			return fmt.Errorf("case %q not found; close IDs with the same endpoint: %s", o.caseID, strings.Join(closeIDs, ", "))
		}
		return fmt.Errorf("case %q not found (seed %d); use 'apifuzz tcp list --template %s --seed %d' to list case IDs",
			o.caseID, o.seed, o.templatePath, o.seed)
	}

	ctx, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignals()
	ctx, cancel := context.WithTimeout(ctx, o.timeout)
	defer cancel()

	if o.verbose {
		fmt.Fprintf(out, "case:        %s\n", c.ID)
		fmt.Fprintf(out, "category:    %s\n", c.Category)
		fmt.Fprintf(out, "description: %s\n", c.Description)
	} else {
		fmt.Fprintf(out, "case:      %s\n", c.ID)
	}

	fmt.Fprintf(out, "sent:      %d byte(s)\n", len(c.Body))
	printHexDump(out, c.Body, tcpReplayDumpLimit)

	resp, latency, kind, sendErr := tcpfuzz.Send(ctx, o.target, c.Body, o.timeout, tmpl.Response)
	fmt.Fprintf(out, "response:  %d byte(s)\n", len(resp))
	printHexDump(out, resp, tcpReplayDumpLimit)

	kindStr := string(kind)
	if kindStr == "" {
		kindStr = "none"
	}
	fmt.Fprintf(out, "latency:   %s\n", formatDur(latency))
	fmt.Fprintf(out, "error:     %s\n", kindStr)
	if sendErr != nil && o.verbose {
		fmt.Fprintf(out, "detail:    %v\n", sendErr)
	}
	return nil
}

// printHexDump writes an encoding/hex dump of at most limit bytes of data.
func printHexDump(w io.Writer, data []byte, limit int) {
	if len(data) == 0 {
		fmt.Fprintln(w, "(empty)")
		return
	}
	shown := data
	if limit > 0 && len(shown) > limit {
		shown = shown[:limit]
	}
	fmt.Fprint(w, hex.Dump(shown))
	if len(shown) < len(data) {
		fmt.Fprintf(w, "... (%d more bytes)\n", len(data)-len(shown))
	}
}

type tcpListOptions struct {
	templatePath string
	seed         uint64
	category     string
}

func newTCPListCmd() *cobra.Command {
	var o tcpListOptions

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List generated TCP case IDs without sending anything",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runTCPList(cmd, o)
		},
	}

	cmd.Flags().StringVar(&o.templatePath, "template", "", "path to the protocol template JSON (required)")
	cmd.Flags().Uint64Var(&o.seed, "seed", 0, "generation seed")
	cmd.Flags().StringVar(&o.category, "category", "", "only list one category (or all)")
	_ = cmd.MarkFlagRequired("template")
	return cmd
}

func runTCPList(cmd *cobra.Command, o tcpListOptions) error {
	categories := make(map[model.Category]bool, len(allCategories))
	if o.category == "" {
		for _, cat := range allCategories {
			categories[cat] = true
		}
	} else {
		parsed, err := parseCategories(o.category)
		if err != nil {
			return err
		}
		categories = parsed
	}

	tmpl, err := tcpfuzz.LoadTemplate(o.templatePath)
	if err != nil {
		return err
	}
	cases := tcpfuzz.Mutate(tmpl, o.seed)
	cases = filterCases(cases, categories, "")

	out := cmd.OutOrStdout()
	if len(cases) == 0 {
		fmt.Fprintln(out, "no cases")
		return nil
	}

	tw := tabwriter.NewWriter(out, 0, 8, 2, ' ', 0)
	fmt.Fprintln(tw, "CASE ID\tCATEGORY\tDESCRIPTION")
	for _, c := range cases {
		fmt.Fprintf(tw, "%s\t%s\t%s\n", c.ID, c.Category, truncateText(c.Description, listDescriptionWidth))
	}
	return tw.Flush()
}
