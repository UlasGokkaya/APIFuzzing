package report

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"apifuzz/internal/model"
)

func mustDur(ms float64) time.Duration {
	return time.Duration(ms * float64(time.Millisecond))
}

func sampleReport() *model.Report {
	start := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	end := start.Add(90 * time.Second)

	itemStats := model.GroupStats{
		Name:        "GET /items/{id}",
		Requests:    600,
		StatusCodes: map[int]int{200: 540, 400: 30, 500: 20, 503: 10},
		Errors:      map[string]int{"timeout": 12, "conn_reset": 3},
		ServerErr:   30,
		Timeouts:    12,
		ErrorRate:   45.0 / 600.0,
		Latency: model.LatencyStats{
			Count: 585,
			Min:   mustDur(2),
			Max:   mustDur(4200),
			Mean:  mustDur(48),
			P50:   mustDur(24.5),
			P95:   mustDur(210.3),
			P99:   mustDur(940.0),
		},
	}
	orderStats := model.GroupStats{
		Name:        "POST /orders",
		Requests:    400,
		StatusCodes: map[int]int{201: 310, 400: 40, 500: 30},
		Errors:      map[string]int{"timeout": 8, "eof": 2},
		ServerErr:   35,
		Timeouts:    8,
		ErrorRate:   45.0 / 400.0,
		Latency: model.LatencyStats{
			Count: 390,
			Min:   mustDur(5),
			Max:   mustDur(6100),
			Mean:  mustDur(120),
			P50:   mustDur(62.0),
			P95:   mustDur(512.8),
			P99:   mustDur(1800.0),
		},
	}

	validStats := model.GroupStats{
		Name:        string(model.CatValid),
		Requests:    300,
		StatusCodes: map[int]int{200: 180, 201: 110, 400: 10},
		Errors:      map[string]int{},
		ServerErr:   0,
		Timeouts:    0,
		ErrorRate:   0,
		Latency: model.LatencyStats{
			Count: 300,
			Min:   mustDur(2),
			Max:   mustDur(400),
			Mean:  mustDur(30),
			P50:   mustDur(20),
			P95:   mustDur(95),
			P99:   mustDur(180),
		},
	}
	boundaryStats := model.GroupStats{
		Name:        string(model.CatBoundary),
		Requests:    350,
		StatusCodes: map[int]int{200: 250, 400: 75, 500: 15, 503: 10},
		Errors:      map[string]int{"timeout": 10},
		ServerErr:   25,
		Timeouts:    10,
		ErrorRate:   35.0 / 350.0,
		Latency: model.LatencyStats{
			Count: 340,
			Min:   mustDur(3),
			Max:   mustDur(3900),
			Mean:  mustDur(75),
			P50:   mustDur(31),
			P95:   mustDur(310),
			P99:   mustDur(1500),
		},
	}
	malformedStats := model.GroupStats{
		Name:        string(model.CatMalformed),
		Requests:    350,
		StatusCodes: map[int]int{400: 300, 500: 30, 201: 10},
		Errors:      map[string]int{"timeout": 10, "eof": 2},
		ServerErr:   40,
		Timeouts:    10,
		ErrorRate:   52.0 / 350.0,
		Latency: model.LatencyStats{
			Count: 338,
			Min:   mustDur(1),
			Max:   mustDur(6100),
			Mean:  mustDur(60),
			P50:   mustDur(28),
			P95:   mustDur(260),
			P99:   mustDur(1200),
		},
	}

	overall := model.GroupStats{
		Name:        "overall",
		Requests:    1000,
		StatusCodes: map[int]int{200: 540, 201: 310, 400: 70, 500: 50, 503: 20},
		Errors:      map[string]int{"timeout": 20, "conn_reset": 3, "eof": 2},
		ServerErr:   70,
		Timeouts:    20,
		ErrorRate:   100.0 / 1000.0,
		Latency: model.LatencyStats{
			Count: 975,
			Min:   mustDur(1.2),
			Max:   mustDur(6100),
			Mean:  mustDur(72.4),
			P50:   mustDur(42.0),
			P95:   mustDur(312.5),
			P99:   mustDur(1450.0),
		},
	}

	bounds := []float64{1, 2, 5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000, math.MaxFloat64}
	counts := []int{12, 48, 130, 190, 210, 160, 105, 62, 35, 18, 7, 3, 0, 0}

	mem := make([]model.MemSample, 0, 7)
	base := uint64(64 * 1024 * 1024)
	for i := 0; i < 7; i++ {
		mem = append(mem, model.MemSample{
			At:    start.Add(time.Duration(i*15) * time.Second),
			Bytes: base + uint64(i)*8*1024*1024,
		})
	}

	return &model.Report{
		Tool:        "apifuzz",
		Version:     "0.4.2",
		StartedAt:   start,
		FinishedAt:  end,
		Target:      "http://127.0.0.1:8080",
		SpecPath:    "target/openapi.yaml",
		Seed:        424242,
		Concurrency: 16,
		Overall:     overall,
		ByEndpoint:  []model.GroupStats{itemStats, orderStats},
		ByCategory:  []model.GroupStats{validStats, boundaryStats, malformedStats},
		Anomalies: []model.Anomaly{
			{
				Kind:        model.AnServerError,
				Severity:    model.SevCritical,
				Endpoint:    "POST /orders",
				CaseID:      "POST /orders#malformed#7",
				Category:    model.CatMalformed,
				Description: "5xx response on POST /orders",
				Count:       30,
				Reproduce:   "apifuzz replay --case 'POST /orders#malformed#7'",
			},
			{
				Kind:        model.AnTimeout,
				Severity:    model.SevHigh,
				Endpoint:    "GET /items/{id}",
				CaseID:      "GET /items/{id}#boundary#3",
				CaseIDs:     []string{"GET /items/{id}#boundary#3", "GET /items/{id}#boundary#5", "GET /items/{id}#boundary#8"},
				Category:    model.CatBoundary,
				Description: "Timeout on GET /items/{id} (boundary): 3 case(s), 12 request(s)",
				Count:       12,
				Reproduce:   "apifuzz replay --case 'GET /items/{id}#boundary#3'",
			},
			{
				Kind:        model.AnLatencySpike,
				Severity:    model.SevMedium,
				Endpoint:    "GET /items/{id}",
				CaseID:      "GET /items/{id}#overflow#9",
				Category:    model.CatOverflow,
				Description: "latency spike to 4200ms on GET /items/{id}",
				Count:       4,
				Reproduce:   "apifuzz replay --case 'GET /items/{id}#overflow#9'",
			},
			{
				Kind:        model.AnMemoryLeak,
				Severity:    model.SevLow,
				Description: "sustained memory growth of 8.0 MiB per 15s",
				Count:       1,
				Reproduce:   "apifuzz replay --monitor",
			},
		},
		Memory:          mem,
		Throughput:      11.11,
		HistogramBounds: bounds,
		HistogramCounts: counts,
	}
}

func readReportHTML(t *testing.T, r *model.Report) (string, string) {
	t.Helper()
	dir := t.TempDir()
	path, err := (HTML{}).Write(r, dir)
	if err != nil {
		t.Fatalf("HTML.Write: %v", err)
	}
	if path != filepath.Join(dir, "report.html") {
		t.Fatalf("unexpected HTML path %q", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read HTML: %v", err)
	}
	return path, string(data)
}

func TestJSONRoundTrip(t *testing.T) {
	r := sampleReport()
	dir := t.TempDir()
	path, err := (JSON{}).Write(r, dir)
	if err != nil {
		t.Fatalf("JSON.Write: %v", err)
	}
	if path != filepath.Join(dir, "report.json") {
		t.Fatalf("unexpected JSON path %q", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read JSON: %v", err)
	}
	if !strings.Contains(string(data), "\n  \"tool\": \"apifuzz\",") {
		t.Errorf("JSON does not look 2-space indented")
	}
	var got model.Report
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatalf("unmarshal JSON: %v", err)
	}
	if got.Tool != r.Tool || got.Version != r.Version || got.Target != r.Target {
		t.Errorf("header mismatch: %+v", got)
	}
	if got.SpecPath != r.SpecPath || got.Seed != r.Seed || got.Concurrency != r.Concurrency {
		t.Errorf("config mismatch: spec=%q seed=%d conc=%d", got.SpecPath, got.Seed, got.Concurrency)
	}
	if !got.StartedAt.Equal(r.StartedAt) || !got.FinishedAt.Equal(r.FinishedAt) {
		t.Errorf("timestamps mismatch")
	}
	if got.Overall.Requests != r.Overall.Requests || got.Overall.ServerErr != r.Overall.ServerErr ||
		got.Overall.Timeouts != r.Overall.Timeouts || got.Overall.ErrorRate != r.Overall.ErrorRate {
		t.Errorf("overall mismatch: %+v", got.Overall)
	}
	if got.Overall.Latency.P99 != r.Overall.Latency.P99 {
		t.Errorf("p99 mismatch: %v", got.Overall.Latency.P99)
	}
	if len(got.ByEndpoint) != 2 || len(got.ByCategory) != 3 {
		t.Errorf("group counts mismatch: endpoints=%d categories=%d", len(got.ByEndpoint), len(got.ByCategory))
	}
	if got.ByEndpoint[0].Name != "GET /items/{id}" || got.ByEndpoint[1].Latency.P95 != r.ByEndpoint[1].Latency.P95 {
		t.Errorf("endpoint stats mismatch: %+v", got.ByEndpoint)
	}
	if len(got.Anomalies) != 4 {
		t.Fatalf("anomaly count = %d, want 4", len(got.Anomalies))
	}
	for i, a := range got.Anomalies {
		want := r.Anomalies[i]
		if a.Kind != want.Kind || a.Severity != want.Severity || a.Description != want.Description ||
			a.Count != want.Count || a.Reproduce != want.Reproduce || a.Endpoint != want.Endpoint ||
			a.Category != want.Category || a.CaseID != want.CaseID || !slices.Equal(a.CaseIDs, want.CaseIDs) {
			t.Errorf("anomaly %d mismatch: got %+v want %+v", i, a, want)
		}
	}
	if n := len(got.Anomalies[1].CaseIDs); n != 3 {
		t.Errorf("grouped anomaly caseIds = %v, want 3 entries", got.Anomalies[1].CaseIDs)
	}
	if len(got.Memory) != len(r.Memory) {
		t.Fatalf("memory samples = %d, want %d", len(got.Memory), len(r.Memory))
	}
	for i := range got.Memory {
		if !got.Memory[i].At.Equal(r.Memory[i].At) || got.Memory[i].Bytes != r.Memory[i].Bytes {
			t.Errorf("memory sample %d mismatch: %+v", i, got.Memory[i])
		}
	}
	if got.Throughput != r.Throughput {
		t.Errorf("throughput = %v, want %v", got.Throughput, r.Throughput)
	}
	if len(got.HistogramBounds) != len(r.HistogramBounds) || len(got.HistogramCounts) != len(r.HistogramCounts) {
		t.Fatalf("histogram lengths mismatch")
	}
	for i := range r.HistogramCounts {
		if got.HistogramCounts[i] != r.HistogramCounts[i] || got.HistogramBounds[i] != r.HistogramBounds[i] {
			t.Errorf("histogram bucket %d mismatch", i)
		}
	}
}

func TestHTMLReport(t *testing.T) {
	r := sampleReport()
	_, html := readReportHTML(t, r)

	if !strings.HasPrefix(html, "<!DOCTYPE html>") {
		t.Error("HTML missing doctype")
	}
	expected := []string{
		r.Tool, r.Version, r.Target, r.SpecPath, "424242", "16",
		"Total requests", "Error rate", "5xx errors", "Timeouts",
		"p50 latency", "p95 latency", "p99 latency", "Anomalies",
		"Latency histogram", "Target memory usage", "Status code distribution",
		"Results by endpoint", "Results by category", "Anomalies",
		`<svg`, `class="chart"`, "<polyline", "<title>",
		"&lt;=1ms", "&lt;=1000ms", "&gt;10s",
		"GET /items/{id}", "POST /orders", "boundary", "malformed", "valid",
		"42.0", "312.5", "1450.0", "10.0%", "11.1 req/s",
		"sev-critical", "sev-high", "sev-medium", "sev-low",
		"No latency histogram", // negative check below ensures this is absent
	}
	// Remove intentionally-not-expected entries.
	expected = expected[:len(expected)-1]
	for _, want := range expected {
		if !strings.Contains(html, want) {
			t.Errorf("HTML missing %q", want)
		}
	}
	if strings.Contains(html, "No latency histogram data") {
		t.Error("HTML shows empty histogram state for non-empty histogram")
	}
	for _, a := range r.Anomalies {
		if !strings.Contains(html, a.Description) {
			t.Errorf("HTML missing anomaly description %q", a.Description)
		}
	}
	// Grouped anomaly: case count column, reproduce command for the first case,
	// and a collapsible list of the other case IDs.
	if n := strings.Count(html, `<td class="num">3</td>`); n != 1 {
		t.Errorf("HTML has %d cells with case count 3, want 1", n)
	}
	if !strings.Contains(html, "+2 more cases") {
		t.Error("HTML missing '+2 more cases' summary")
	}
	if n := strings.Count(html, `<details class="more-cases">`); n != 1 {
		t.Errorf("HTML has %d more-cases blocks, want 1", n)
	}
	for _, id := range []string{"GET /items/{id}#boundary#5", "GET /items/{id}#boundary#8"} {
		if !strings.Contains(html, "<code>"+id+"</code>") {
			t.Errorf("HTML missing other case ID %q in more-cases list", id)
		}
	}
	if strings.Contains(html, "<code>GET /items/{id}#boundary#3</code>") {
		t.Error("first case ID should not be repeated in the more-cases list")
	}
	if i5, i8 := strings.Index(html, "#boundary#5"), strings.Index(html, "#boundary#8"); i5 < 0 || i8 < 0 || i5 > i8 {
		t.Error("other case IDs are not listed in sorted order")
	}
	if !strings.Contains(html, "Copy") || !strings.Contains(html, "data-copy=") {
		t.Error("HTML missing copy button for reproduce command")
	}
	if strings.Contains(html, "<script src") || strings.Contains(html, "<link ") {
		t.Error("HTML references an external script or stylesheet")
	}
	// No resource URLs other than the target URL text.
	stripped := strings.ReplaceAll(html, r.Target, "")
	if strings.Contains(stripped, "http://") || strings.Contains(stripped, "https://") {
		t.Error("HTML contains an external http(s) reference")
	}
	if !strings.Contains(html, "@media (prefers-color-scheme: dark)") {
		t.Error("HTML missing dark color scheme support")
	}
	if !strings.Contains(html, "font-family:") || !strings.Contains(html, "<style>") {
		t.Error("HTML missing inline styles")
	}
}

func TestHTMLEmptyReport(t *testing.T) {
	_, html := readReportHTML(t, &model.Report{Tool: "apifuzz", Version: "0.1.0", Target: "http://localhost:9999"})
	if !strings.Contains(html, "No anomalies detected") {
		t.Error("empty report missing 'No anomalies detected'")
	}
	if !strings.Contains(html, "No latency histogram data") {
		t.Error("empty report missing latency empty state")
	}
	stripped := strings.ReplaceAll(html, "http://localhost:9999", "")
	if strings.Contains(stripped, "http://") || strings.Contains(stripped, "https://") {
		t.Error("empty report contains external http(s) reference")
	}
}

func TestHTMLEscapesMaliciousDescription(t *testing.T) {
	r := sampleReport()
	r.Target = "http://localhost:1234"
	r.Anomalies = []model.Anomaly{
		{
			Kind:        model.AnServerError,
			Severity:    model.SevCritical,
			Endpoint:    "GET /x",
			Category:    model.CatMalformed,
			Description: `<script>alert(1)</script>`,
			Count:       1,
			Reproduce:   `apifuzz replay --case "<script>"`,
		},
	}
	_, html := readReportHTML(t, r)
	if strings.Contains(html, "<script>alert(1)</script>") {
		t.Error("malicious description rendered raw")
	}
	if !strings.Contains(html, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Error("malicious description not present in escaped form")
	}
	if !strings.Contains(html, "&lt;script&gt;") {
		t.Error("reproduce command not escaped")
	}
	// The only <script> blocks should be our own inline script.
	if n := strings.Count(html, "<script"); n != 1 {
		t.Errorf("found %d script tags, want 1", n)
	}
}

func TestWriteAllSmoke(t *testing.T) {
	r := sampleReport()
	dir := t.TempDir()
	paths, err := WriteAll(r, dir)
	if err != nil {
		t.Fatalf("WriteAll: %v", err)
	}
	wantPaths := []string{filepath.Join(dir, "report.json"), filepath.Join(dir, "report.html")}
	if len(paths) != len(wantPaths) || paths[0] != wantPaths[0] || paths[1] != wantPaths[1] {
		t.Fatalf("paths = %v, want %v", paths, wantPaths)
	}
	for _, p := range wantPaths {
		info, err := os.Stat(p)
		if err != nil {
			t.Fatalf("stat %s: %v", p, err)
		}
		if info.Size() == 0 {
			t.Errorf("%s is empty", p)
		}
	}
	jsonData, err := os.ReadFile(paths[0])
	if err != nil {
		t.Fatal(err)
	}
	var decoded model.Report
	if err := json.Unmarshal(jsonData, &decoded); err != nil {
		t.Fatalf("report.json invalid: %v", err)
	}
	if decoded.Tool != r.Tool {
		t.Errorf("round-tripped tool = %q, want %q", decoded.Tool, r.Tool)
	}
	htmlData, err := os.ReadFile(paths[1])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(htmlData), "</html>") {
		t.Error("report.html appears truncated")
	}

	// Writing into a nested, not-yet-existing directory also works.
	nested := filepath.Join(dir, "a", "b", "c")
	paths, err = WriteAll(r, nested)
	if err != nil {
		t.Fatalf("WriteAll nested: %v", err)
	}
	if len(paths) != 2 {
		t.Fatalf("nested paths = %v", paths)
	}
}

func TestReporterInterface(t *testing.T) {
	var _ model.Reporter = JSON{}
	var _ model.Reporter = HTML{}
}

func TestTemplateHelpers(t *testing.T) {
	if got := bucketLabel(1, false); got != "<=1ms" {
		t.Errorf("bucketLabel(1) = %q, want <=1ms", got)
	}
	if got := bucketLabel(1000, false); got != "<=1000ms" {
		t.Errorf("bucketLabel(1000) = %q, want <=1000ms", got)
	}
	if got := bucketLabel(math.MaxFloat64, true); got != ">10s" {
		t.Errorf("bucketLabel(MaxFloat64) = %q, want >10s", got)
	}
	if got := bucketLabel(math.MaxFloat64, false); got != ">10s" {
		t.Errorf("bucketLabel(MaxFloat64, last=false) = %q, want >10s", got)
	}
	fns := templateFuncs()
	ms := fns["ms"].(func(time.Duration) string)
	if got := ms(12300 * time.Microsecond); got != "12.3" {
		t.Errorf("ms(12.3ms) = %q, want 12.3", got)
	}
	pct := fns["pct"].(func(float64) string)
	if got := pct(0.1234); got != "12.3%" {
		t.Errorf("pct(0.1234) = %q, want 12.3%%", got)
	}
	sev := fns["sevClass"].(func(model.Severity) string)
	for _, tc := range []struct {
		in   model.Severity
		want string
	}{
		{model.SevCritical, "sev-critical"},
		{model.SevHigh, "sev-high"},
		{model.SevMedium, "sev-medium"},
		{model.SevLow, "sev-low"},
	} {
		if got := sev(tc.in); got != tc.want {
			t.Errorf("sevClass(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	cc := fns["caseCount"].(func(model.Anomaly) int)
	mc := fns["moreCases"].(func(model.Anomaly) int)
	cases := []struct {
		name      string
		a         model.Anomaly
		wantCount int
		wantMore  int
	}{
		{"grouped", model.Anomaly{CaseID: "a", CaseIDs: []string{"a", "b", "c"}}, 3, 2},
		{"single caseIDs", model.Anomaly{CaseID: "a", CaseIDs: []string{"a"}}, 1, 0},
		{"legacy caseID only", model.Anomaly{CaseID: "a"}, 1, 0},
		{"no cases", model.Anomaly{}, 0, 0},
	}
	for _, tc := range cases {
		if got := cc(tc.a); got != tc.wantCount {
			t.Errorf("%s: caseCount = %d, want %d", tc.name, got, tc.wantCount)
		}
		if got := mc(tc.a); got != tc.wantMore {
			t.Errorf("%s: moreCases = %d, want %d", tc.name, got, tc.wantMore)
		}
	}
}

func TestWriteSample(t *testing.T) {
	if os.Getenv("APIFUZZ_WRITE_SAMPLE") != "1" {
		t.Skip("set APIFUZZ_WRITE_SAMPLE=1 to write ../../reports/sample")
	}
	outDir := filepath.Join("..", "..", "reports", "sample")
	paths, err := WriteAll(sampleReport(), outDir)
	if err != nil {
		t.Fatalf("WriteAll sample: %v", err)
	}
	if len(paths) != 2 {
		t.Fatalf("expected 2 files, got %v", paths)
	}
	for _, p := range paths {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("sample file missing: %v", err)
		}
	}
	t.Logf("wrote sample report to %s", outDir)
}
