package main

import (
	"fmt"
	"io"
	"text/tabwriter"
	"time"

	"apifuzz/internal/model"
)

// printPlan writes the pre-run plan summary: seed, target, endpoints and case
// counts per category.
func printPlan(w io.Writer, specPath, target string, seed uint64, derivedSeed bool, eps []model.Endpoint, cases []model.FuzzCase, endpointFilter, watcher string) {
	fmt.Fprintf(w, "apifuzz %s run\n", version)
	fmt.Fprintf(w, "  spec:     %s\n", specPath)
	fmt.Fprintf(w, "  target:   %s\n", target)
	if derivedSeed {
		fmt.Fprintf(w, "  seed:     %d (derived from time; pass --seed %d to reproduce)\n", seed, seed)
	} else {
		fmt.Fprintf(w, "  seed:     %d\n", seed)
	}
	if endpointFilter != "" {
		fmt.Fprintf(w, "  endpoint: %s\n", endpointFilter)
	}
	if watcher != "" {
		fmt.Fprintf(w, "  monitor:  %s\n", watcher)
	}
	fmt.Fprintf(w, "  plan:     %d endpoint(s), %d case(s)\n", len(eps), len(cases))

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

// printSummary writes the post-run totals, latency percentiles, top anomalies
// and report file paths to stdout.
func printSummary(w io.Writer, rep *model.Report, files []string) {
	o := rep.Overall
	fmt.Fprintln(w, "run summary")
	tw := tabwriter.NewWriter(w, 0, 8, 2, ' ', 0)
	fmt.Fprintf(tw, "  requests\t%d\n", o.Requests)
	fmt.Fprintf(tw, "  error rate\t%.2f%%\n", o.ErrorRate*100)
	fmt.Fprintf(tw, "  server errors\t%d\n", o.ServerErr)
	fmt.Fprintf(tw, "  timeouts\t%d\n", o.Timeouts)
	fmt.Fprintf(tw, "  throughput\t%.1f req/s\n", rep.Throughput)
	fmt.Fprintf(tw, "  duration\t%s\n", formatDur(rep.FinishedAt.Sub(rep.StartedAt)))
	fmt.Fprintf(tw, "  p50\t%s\n", formatDur(o.Latency.P50))
	fmt.Fprintf(tw, "  p95\t%s\n", formatDur(o.Latency.P95))
	fmt.Fprintf(tw, "  p99\t%s\n", formatDur(o.Latency.P99))
	_ = tw.Flush()
	fmt.Fprintln(w)

	if len(rep.Anomalies) == 0 {
		fmt.Fprintln(w, "anomalies: none")
	} else {
		shown := len(rep.Anomalies)
		if shown > 10 {
			shown = 10
		}
		fmt.Fprintf(w, "anomalies: %d (top %d)\n", len(rep.Anomalies), shown)
		tw = tabwriter.NewWriter(w, 0, 8, 2, ' ', 0)
		fmt.Fprintln(tw, "  SEVERITY\tKIND\tENDPOINT\tDESCRIPTION")
		for _, a := range rep.Anomalies[:shown] {
			endpoint := a.Endpoint
			if endpoint == "" {
				endpoint = "-"
			}
			fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\n", a.Severity, a.Kind, endpoint, a.Description)
		}
		_ = tw.Flush()
	}

	if len(files) > 0 {
		fmt.Fprintln(w, "\nreports:")
		for _, f := range files {
			fmt.Fprintf(w, "  %s\n", f)
		}
	}
}

// formatDur renders a duration compactly for tables.
func formatDur(d time.Duration) string {
	if d <= 0 {
		return "0s"
	}
	return d.Round(10 * time.Microsecond).String()
}
