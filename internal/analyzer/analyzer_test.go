package analyzer

import (
	"math"
	"slices"
	"strings"
	"testing"
	"time"

	"apifuzz/internal/model"
)

func TestLatencyPercentiles(t *testing.T) {
	ds := make([]time.Duration, 100)
	for i := range ds {
		ds[i] = time.Duration(i+1) * time.Millisecond
	}
	got := Latency(ds)
	if got.Count != 100 {
		t.Fatalf("count = %d, want 100", got.Count)
	}
	if got.Min != time.Millisecond || got.Max != 100*time.Millisecond {
		t.Errorf("min/max = %v/%v", got.Min, got.Max)
	}
	if got.Mean != 50500*time.Microsecond {
		t.Errorf("mean = %v, want 50.5ms", got.Mean)
	}
	cases := []struct {
		name string
		got  time.Duration
		want time.Duration
	}{
		{"p50", got.P50, 50 * time.Millisecond},
		{"p95", got.P95, 95 * time.Millisecond},
		{"p99", got.P99, 99 * time.Millisecond},
	}
	for _, tc := range cases {
		if tc.got != tc.want {
			t.Errorf("%s = %v, want %v", tc.name, tc.got, tc.want)
		}
	}
	// Input must not be mutated.
	for i, d := range ds {
		if d != time.Duration(i+1)*time.Millisecond {
			t.Fatalf("input mutated at %d", i)
		}
	}
	if z := Latency(nil); z != (model.LatencyStats{}) {
		t.Errorf("empty latency = %+v, want zero", z)
	}
}

func TestGroupErrorRateAndLatency(t *testing.T) {
	rs := []model.Result{
		{CaseID: "c1", Endpoint: "GET /a", Category: model.CatValid, StatusCode: 200, Latency: 10 * time.Millisecond},
		{CaseID: "c2", Endpoint: "GET /a", Category: model.CatBoundary, StatusCode: 500, Latency: 20 * time.Millisecond},
		{CaseID: "c3", Endpoint: "GET /a", Category: model.CatType, StatusCode: 503, Latency: 30 * time.Millisecond},
		{CaseID: "c4", Endpoint: "GET /a", Category: model.CatMalformed, StatusCode: 0, Latency: 5 * time.Second, ErrorKind: model.ErrTimeout},
		{CaseID: "c5", Endpoint: "GET /a", Category: model.CatOverflow, StatusCode: 0, Latency: 7 * time.Second, ErrorKind: model.ErrConnReset},
	}
	got := Group("GET /a", rs)
	if got.Requests != 5 || got.ServerErr != 2 || got.Timeouts != 1 {
		t.Fatalf("counts = %+v", got)
	}
	// errors: 2 5xx + 2 transport error results = 4 / 5
	if want := 0.8; math.Abs(got.ErrorRate-want) > 1e-9 {
		t.Errorf("errorRate = %v, want %v", got.ErrorRate, want)
	}
	if got.StatusCodes[200] != 1 || got.StatusCodes[500] != 1 || got.StatusCodes[503] != 1 || got.StatusCodes[0] != 0 {
		t.Errorf("statusCodes = %v", got.StatusCodes)
	}
	if got.Errors["timeout"] != 1 || got.Errors["conn_reset"] != 1 || len(got.Errors) != 2 {
		t.Errorf("errors = %v", got.Errors)
	}
	// Latency only over the 3 non-transport-error results.
	if got.Latency.Count != 3 || got.Latency.Max != 30*time.Millisecond || got.Latency.Min != 10*time.Millisecond {
		t.Errorf("latency = %+v", got.Latency)
	}
	empty := Group("none", nil)
	if empty.Requests != 0 || empty.ErrorRate != 0 || empty.Latency.Count != 0 {
		t.Errorf("empty group = %+v", empty)
	}
}

func TestHistogram(t *testing.T) {
	rs := []model.Result{
		{Latency: 500 * time.Microsecond},
		{Latency: 1 * time.Millisecond},
		{Latency: 3 * time.Millisecond},
		{Latency: 100 * time.Second},
		{Latency: 50 * time.Millisecond, ErrorKind: model.ErrTimeout},
	}
	bounds, counts := Histogram(rs)
	if len(bounds) != len(counts) || bounds[len(bounds)-1] != math.MaxFloat64 {
		t.Fatalf("bounds/counts mismatch: %v %v", bounds, counts)
	}
	total := 0
	for _, c := range counts {
		total += c
	}
	if total != 4 {
		t.Errorf("total counted = %d, want 4 (transport error excluded)", total)
	}
	if counts[0] != 2 { // <=1ms: 0.5ms and 1ms
		t.Errorf("bucket <=1ms = %d, want 2", counts[0])
	}
	if counts[2] != 1 { // <=5ms
		t.Errorf("bucket <=5ms = %d, want 1", counts[2])
	}
	if counts[len(counts)-1] != 1 { // >10000ms
		t.Errorf("overflow bucket = %d, want 1", counts[len(counts)-1])
	}
}

func TestAnomaliesServerErrorMerging(t *testing.T) {
	rs := []model.Result{
		// Cases ep#boundary#1 and ep#boundary#2 both fail with 500/503 on the
		// same endpoint and category, so they merge into one anomaly.
		{CaseID: "ep#boundary#2", Endpoint: "GET /x", Category: model.CatBoundary, StatusCode: 503, Latency: 10 * time.Millisecond},
		{CaseID: "ep#boundary#1", Endpoint: "GET /x", Category: model.CatBoundary, StatusCode: 500, Latency: 10 * time.Millisecond},
		{CaseID: "ep#boundary#1", Endpoint: "GET /x", Category: model.CatBoundary, StatusCode: 500, Latency: 10 * time.Millisecond},
		{CaseID: "ep#valid#1", Endpoint: "GET /y", Category: model.CatValid, StatusCode: 500, Latency: 10 * time.Millisecond},
	}
	for i := 0; i < 3; i++ {
		rs = append(rs, model.Result{
			CaseID: "ep#type#1", Endpoint: "GET /x", Category: model.CatType,
			StatusCode: 502, Latency: 10 * time.Millisecond,
		})
	}
	got := Anomalies(rs, nil, 42, "spec.yaml", "http://localhost:8080", DefaultOptions())
	if len(got) != 3 {
		t.Fatalf("anomalies = %d, want 3: %+v", len(got), got)
	}
	byCase := map[string]model.Anomaly{}
	for _, a := range got {
		byCase[a.CaseID] = a
	}
	a1 := byCase["ep#boundary#1"]
	if a1.Kind != model.AnServerError || a1.Count != 3 || a1.Severity != model.SevCritical {
		t.Errorf("merged server error = %+v", a1)
	}
	if want := []string{"ep#boundary#1", "ep#boundary#2"}; !slices.Equal(a1.CaseIDs, want) {
		t.Errorf("caseIDs = %v, want %v", a1.CaseIDs, want)
	}
	if a1.CaseID != "ep#boundary#1" {
		t.Errorf("caseID = %q, want first of caseIDs", a1.CaseID)
	}
	if a1.Reproduce != "apifuzz replay --spec spec.yaml --target http://localhost:8080 --seed 42 --case 'ep#boundary#1'" {
		t.Errorf("reproduce = %q", a1.Reproduce)
	}
	if want := "HTTP 500/503 on GET /x (boundary): 2 case(s), 3 response(s)"; a1.Description != want {
		t.Errorf("description = %q, want %q", a1.Description, want)
	}
	a2 := byCase["ep#type#1"]
	if a2.Count != 3 || a2.Severity != model.SevCritical {
		t.Errorf("3-count server error = %+v", a2)
	}
	if want := []string{"ep#type#1"}; !slices.Equal(a2.CaseIDs, want) {
		t.Errorf("caseIDs = %v, want %v", a2.CaseIDs, want)
	}
	if want := "HTTP 502 on GET /x (type): 1 case(s), 3 response(s)"; a2.Description != want {
		t.Errorf("description = %q, want %q", a2.Description, want)
	}
	a3 := byCase["ep#valid#1"]
	if a3.Severity != model.SevHigh || a3.Count != 1 {
		t.Errorf("1-count server error = %+v", a3)
	}
	if want := "HTTP 500 on GET /y (valid): 1 case(s), 1 response(s)"; a3.Description != want {
		t.Errorf("description = %q, want %q", a3.Description, want)
	}
}

func TestAnomaliesTransportAndTimeout(t *testing.T) {
	rs := []model.Result{
		{CaseID: "c1", Endpoint: "GET /x", Category: model.CatType, ErrorKind: model.ErrTimeout},
		{CaseID: "c1", Endpoint: "GET /x", Category: model.CatType, ErrorKind: model.ErrTimeout},
		{CaseID: "c4", Endpoint: "GET /x", Category: model.CatType, ErrorKind: model.ErrTimeout},
		{CaseID: "c2", Endpoint: "GET /x", Category: model.CatType, ErrorKind: model.ErrRefused},
		{CaseID: "c3", Endpoint: "GET /x", Category: model.CatType, ErrorKind: model.ErrEOF},
		{CaseID: "c3", Endpoint: "GET /x", Category: model.CatType, ErrorKind: model.ErrConnReset},
		// Different category on the same endpoint stays a separate group.
		{CaseID: "c5", Endpoint: "GET /x", Category: model.CatBoundary, ErrorKind: model.ErrTimeout},
	}
	got := Anomalies(rs, nil, 1, "s.yaml", "http://t", DefaultOptions())
	if len(got) != 5 {
		t.Fatalf("got %d anomalies: %+v", len(got), got)
	}
	// Sort: critical c2 first, then high timeout groups, then medium transport.
	if got[0].CaseID != "c2" || got[0].Severity != model.SevCritical || got[0].Kind != model.AnTransport {
		t.Errorf("first = %+v", got[0])
	}
	if got[0].Description != "conn_refused on GET /x (type): 1 case(s), 1 request(s)" {
		t.Errorf("transport description = %q", got[0].Description)
	}
	// High timeouts sorted by count desc: the type group (3 requests, cases c1/c4).
	if got[1].CaseID != "c1" || got[1].Severity != model.SevHigh || got[1].Kind != model.AnTimeout || got[1].Count != 3 {
		t.Errorf("second = %+v", got[1])
	}
	if want := []string{"c1", "c4"}; !slices.Equal(got[1].CaseIDs, want) {
		t.Errorf("timeout caseIDs = %v, want %v", got[1].CaseIDs, want)
	}
	if want := "Timeout on GET /x (type): 2 case(s), 3 request(s)"; got[1].Description != want {
		t.Errorf("timeout description = %q, want %q", got[1].Description, want)
	}
	// The boundary timeout group has only one case and one request.
	if got[2].CaseID != "c5" || got[2].Kind != model.AnTimeout || got[2].Count != 1 || got[2].Severity != model.SevHigh {
		t.Errorf("third = %+v", got[2])
	}
	if want := "Timeout on GET /x (boundary): 1 case(s), 1 request(s)"; got[2].Description != want {
		t.Errorf("timeout description = %q, want %q", got[2].Description, want)
	}
	// Medium transport errors stay split per error kind.
	seenKinds := map[string]bool{}
	for _, a := range got[3:] {
		if a.Kind != model.AnTransport || a.Severity != model.SevMedium {
			t.Errorf("medium transport = %+v", a)
		}
		if a.CaseID != "c3" || a.Count != 1 {
			t.Errorf("medium transport case/count = %+v", a)
		}
		if strings.HasPrefix(a.Description, "eof on GET /x (type):") {
			seenKinds["eof"] = true
		}
		if strings.HasPrefix(a.Description, "conn_reset on GET /x (type):") {
			seenKinds["conn_reset"] = true
		}
	}
	if len(seenKinds) != 2 {
		t.Errorf("medium transport descriptions = %+v", got[3:])
	}
}

func TestAnomaliesLatencySpikes(t *testing.T) {
	rs := make([]model.Result, 0, 202)
	for i := 0; i < 200; i++ {
		rs = append(rs, model.Result{
			CaseID: "base", Endpoint: "GET /x", Category: model.CatValid,
			StatusCode: 200, Latency: 10 * time.Millisecond,
		})
	}
	rs = append(rs, model.Result{
		CaseID: "slow1", Endpoint: "GET /x", Category: model.CatOverflow,
		StatusCode: 200, Latency: 100 * time.Millisecond,
	})
	rs = append(rs, model.Result{
		CaseID: "slow1", Endpoint: "GET /x", Category: model.CatOverflow,
		StatusCode: 200, Latency: 120 * time.Millisecond,
	})
	o := DefaultOptions()
	o.MaxSpikesReported = 1
	got := Anomalies(rs, nil, 1, "s.yaml", "http://t", o)
	var spikes []model.Anomaly
	for _, a := range got {
		if a.Kind == model.AnLatencySpike {
			spikes = append(spikes, a)
		}
	}
	if len(spikes) != 1 {
		t.Fatalf("spikes = %d, want 1 capped: %+v", len(spikes), spikes)
	}
	if spikes[0].CaseID != "slow1" || spikes[0].Count != 2 || spikes[0].Severity != model.SevMedium {
		t.Errorf("spike = %+v", spikes[0])
	}
	if want := []string{"slow1"}; !slices.Equal(spikes[0].CaseIDs, want) {
		t.Errorf("spike caseIDs = %v, want %v", spikes[0].CaseIDs, want)
	}
	if want := "Latency spike on GET /x (overflow): max 120.0 ms over threshold 30.0 ms, 1 case(s)"; spikes[0].Description != want {
		t.Errorf("description = %q, want %q", spikes[0].Description, want)
	}
	// No spikes when latencies are all under 50ms even if above p99*k.
	fast := []model.Result{
		{CaseID: "a", Endpoint: "GET /x", Category: model.CatValid, StatusCode: 200, Latency: 1 * time.Millisecond},
		{CaseID: "b", Endpoint: "GET /x", Category: model.CatValid, StatusCode: 200, Latency: 2 * time.Millisecond},
		{CaseID: "c", Endpoint: "GET /x", Category: model.CatValid, StatusCode: 200, Latency: 40 * time.Millisecond},
	}
	for _, a := range Anomalies(fast, nil, 1, "s.yaml", "http://t", DefaultOptions()) {
		if a.Kind == model.AnLatencySpike {
			t.Errorf("unexpected spike under 50ms: %+v", a)
		}
	}
}

func TestAnomaliesLatencySpikeGrouping(t *testing.T) {
	rs := make([]model.Result, 0, 204)
	for i := 0; i < 200; i++ {
		rs = append(rs, model.Result{
			CaseID: "base", Endpoint: "GET /x", Category: model.CatValid,
			StatusCode: 200, Latency: 10 * time.Millisecond,
		})
	}
	// Two cases on the same endpoint/category merge into one spike anomaly.
	rs = append(rs,
		model.Result{CaseID: "s2", Endpoint: "GET /x", Category: model.CatOverflow, StatusCode: 200, Latency: 100 * time.Millisecond},
		model.Result{CaseID: "s1", Endpoint: "GET /x", Category: model.CatOverflow, StatusCode: 200, Latency: 120 * time.Millisecond},
		model.Result{CaseID: "s2", Endpoint: "GET /x", Category: model.CatOverflow, StatusCode: 200, Latency: 90 * time.Millisecond},
		// A different endpoint/category is its own group with a higher max.
		model.Result{CaseID: "b1", Endpoint: "GET /x", Category: model.CatBoundary, StatusCode: 200, Latency: 200 * time.Millisecond},
		model.Result{CaseID: "y1", Endpoint: "GET /y", Category: model.CatOverflow, StatusCode: 200, Latency: 80 * time.Millisecond},
	)
	o := DefaultOptions()
	got := Anomalies(rs, nil, 1, "s.yaml", "http://t", o)
	var spikes []model.Anomaly
	for _, a := range got {
		if a.Kind == model.AnLatencySpike {
			spikes = append(spikes, a)
		}
	}
	if len(spikes) != 3 {
		t.Fatalf("spikes = %d, want 3: %+v", len(spikes), spikes)
	}
	// Final sort is severity, count desc, CaseID: overflow (count 3) first,
	// then boundary (b1) and GET /y (y1), both count 1.
	if spikes[0].Endpoint != "GET /x" || spikes[0].Category != model.CatOverflow {
		t.Errorf("first spike = %+v", spikes[0])
	}
	grp := spikes[0]
	if want := []string{"s1", "s2"}; !slices.Equal(grp.CaseIDs, want) {
		t.Errorf("grouped spike caseIDs = %v, want %v", grp.CaseIDs, want)
	}
	if grp.CaseID != "s1" || grp.Count != 3 {
		t.Errorf("grouped spike case/count = %q/%d, want s1/3", grp.CaseID, grp.Count)
	}
	if want := "Latency spike on GET /x (overflow): max 120.0 ms over threshold 30.0 ms, 2 case(s)"; grp.Description != want {
		t.Errorf("description = %q, want %q", grp.Description, want)
	}
	if spikes[1].Category != model.CatBoundary || spikes[1].Count != 1 {
		t.Errorf("second spike = %+v", spikes[1])
	}
	if spikes[2].Endpoint != "GET /y" || spikes[2].Category != model.CatOverflow {
		t.Errorf("third spike = %+v", spikes[2])
	}

	// MaxSpikesReported caps grouped anomalies, keeping the highest max latency
	// (boundary 200ms and overflow 120ms) and dropping GET /y (80ms).
	o.MaxSpikesReported = 2
	got = Anomalies(rs, nil, 1, "s.yaml", "http://t", o)
	spikes = spikes[:0]
	for _, a := range got {
		if a.Kind == model.AnLatencySpike {
			spikes = append(spikes, a)
		}
	}
	if len(spikes) != 2 {
		t.Fatalf("capped spikes = %d, want 2: %+v", len(spikes), spikes)
	}
	kept := map[model.Category]bool{}
	for _, a := range spikes {
		kept[a.Category] = true
	}
	if !kept[model.CatBoundary] || !kept[model.CatOverflow] {
		t.Errorf("capped spikes = %+v, want boundary and overflow kept", spikes)
	}
}

func TestAnomaliesMemoryLeak(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	makeSamples := func(perSec float64) []model.MemSample {
		samples := make([]model.MemSample, 6)
		const MiB = 1024 * 1024
		for i := range samples {
			samples[i] = model.MemSample{
				At:    base.Add(time.Duration(i) * time.Second),
				Bytes: uint64(10*MiB + i*int(perSec*MiB)),
			}
		}
		return samples
	}
	o := DefaultOptions()

	leak := Anomalies(nil, makeSamples(5), 1, "s.yaml", "http://t", o)
	if len(leak) != 1 || leak[0].Kind != model.AnMemoryLeak || leak[0].Severity != model.SevHigh {
		t.Fatalf("leak anomalies = %+v", leak)
	}
	if leak[0].CaseID != "" || leak[0].Reproduce != "" {
		t.Errorf("memory leak should have no case/reproduce: %+v", leak[0])
	}
	if !strings.Contains(leak[0].Description, "memory grew from") || !strings.Contains(leak[0].Description, "MiB/s") {
		t.Errorf("description = %q", leak[0].Description)
	}
	if got := Anomalies(nil, makeSamples(0), 1, "s.yaml", "http://t", o); len(got) != 0 {
		t.Errorf("flat memory should not be a leak: %+v", got)
	}
	// Fewer than MinMemSamples -> no memory anomaly even with steep growth.
	if got := Anomalies(nil, makeSamples(5)[:4], 1, "s.yaml", "http://t", o); len(got) != 0 {
		t.Errorf("too few samples should not leak: %+v", got)
	}
}

func TestAnomaliesSortOrder(t *testing.T) {
	rs := []model.Result{
		// Critical (refused), count 1.
		{CaseID: "z-crit", Endpoint: "GET /x", Category: model.CatValid, ErrorKind: model.ErrRefused},
		// Two timeout cases on the same endpoint/category merge into one
		// high-severity anomaly with count 4 and CaseID a-high.
		{CaseID: "b-high", Endpoint: "GET /x", Category: model.CatValid, ErrorKind: model.ErrTimeout},
		{CaseID: "b-high", Endpoint: "GET /x", Category: model.CatValid, ErrorKind: model.ErrTimeout},
		{CaseID: "a-high", Endpoint: "GET /x", Category: model.CatValid, ErrorKind: model.ErrTimeout},
		{CaseID: "a-high", Endpoint: "GET /x", Category: model.CatValid, ErrorKind: model.ErrTimeout},
		// High, count 1, on a different endpoint.
		{CaseID: "c-high", Endpoint: "GET /y", Category: model.CatValid, StatusCode: 500},
		// Medium, count 3.
		{CaseID: "m-med", Endpoint: "GET /x", Category: model.CatValid, ErrorKind: model.ErrConnReset},
		{CaseID: "m-med", Endpoint: "GET /x", Category: model.CatValid, ErrorKind: model.ErrConnReset},
		{CaseID: "m-med", Endpoint: "GET /x", Category: model.CatValid, ErrorKind: model.ErrConnReset},
	}
	got := Anomalies(rs, nil, 1, "s.yaml", "http://t", DefaultOptions())
	wantOrder := []struct {
		caseID string
		sev    model.Severity
		count  int
	}{
		{"z-crit", model.SevCritical, 1},
		{"a-high", model.SevHigh, 4},
		{"c-high", model.SevHigh, 1},
		{"m-med", model.SevMedium, 3},
	}
	if len(got) != len(wantOrder) {
		t.Fatalf("got %d anomalies: %+v", len(got), got)
	}
	for i, want := range wantOrder {
		if got[i].CaseID != want.caseID || got[i].Severity != want.sev || got[i].Count != want.count {
			t.Errorf("at %d: got (%s,%s,%d), want (%s,%s,%d)", i, got[i].CaseID, got[i].Severity, got[i].Count, want.caseID, want.sev, want.count)
		}
	}
	if want := []string{"a-high", "b-high"}; !slices.Equal(got[1].CaseIDs, want) {
		t.Errorf("merged timeout caseIDs = %v, want %v", got[1].CaseIDs, want)
	}
}

func TestBuild(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	finish := start.Add(2 * time.Second)
	rs := []model.Result{
		{CaseID: "c1", Endpoint: "POST /a", Category: model.CatValid, StatusCode: 200, Latency: 10 * time.Millisecond},
		{CaseID: "c2", Endpoint: "GET /b", Category: model.CatBoundary, StatusCode: 500, Latency: 20 * time.Millisecond},
		{CaseID: "c3", Endpoint: "GET /b", Category: model.CatBoundary, StatusCode: 200, Latency: 30 * time.Millisecond},
		{CaseID: "c4", Endpoint: "POST /a", Category: model.CatType, StatusCode: 0, Latency: 100 * time.Millisecond, ErrorKind: model.ErrTimeout},
	}
	meta := model.Report{
		Tool:        "apifuzz",
		Version:     "1.0",
		StartedAt:   start,
		FinishedAt:  finish,
		Target:      "http://localhost:8080",
		SpecPath:    "openapi.yaml",
		Seed:        7,
		Concurrency: 4,
	}
	mem := []model.MemSample{{At: start, Bytes: 1 << 20}}
	rep := Build(rs, mem, meta, DefaultOptions())
	if rep.Tool != "apifuzz" || rep.Version != "1.0" || rep.Seed != 7 || rep.Concurrency != 4 ||
		!rep.StartedAt.Equal(start) || !rep.FinishedAt.Equal(finish) ||
		rep.Target != "http://localhost:8080" || rep.SpecPath != "openapi.yaml" {
		t.Errorf("meta not copied: %+v", rep)
	}
	if rep.Overall.Name != "overall" || rep.Overall.Requests != 4 {
		t.Errorf("overall = %+v", rep.Overall)
	}
	if len(rep.ByEndpoint) != 2 || rep.ByEndpoint[0].Name != "GET /b" || rep.ByEndpoint[1].Name != "POST /a" {
		t.Errorf("byEndpoint = %+v", rep.ByEndpoint)
	}
	if len(rep.ByCategory) != 3 ||
		rep.ByCategory[0].Name != "boundary" || rep.ByCategory[1].Name != "type" || rep.ByCategory[2].Name != "valid" {
		t.Errorf("byCategory = %+v", rep.ByCategory)
	}
	if rep.Throughput != 2.0 {
		t.Errorf("throughput = %v, want 2.0", rep.Throughput)
	}
	if len(rep.HistogramBounds) == 0 || len(rep.HistogramBounds) != len(rep.HistogramCounts) {
		t.Errorf("histogram = %v %v", rep.HistogramBounds, rep.HistogramCounts)
	}
	if len(rep.Memory) != 1 {
		t.Errorf("memory = %+v", rep.Memory)
	}
	if len(rep.Anomalies) < 2 { // 500 + timeout
		t.Errorf("anomalies = %+v", rep.Anomalies)
	}
	// Zero/negative duration yields zero throughput.
	meta.FinishedAt = start
	if z := Build(rs, nil, meta, DefaultOptions()); z.Throughput != 0 {
		t.Errorf("throughput for zero duration = %v", z.Throughput)
	}
}

func TestDefaultOptions(t *testing.T) {
	o := DefaultOptions()
	if o.LatencyK != 3 || o.MemGrowthBytesPerSec != 256<<10 || o.MinMemSamples != 5 || o.MaxSpikesReported != 20 {
		t.Errorf("default options = %+v", o)
	}
}

// A large warm-up jump followed by a flat plateau is not a leak; the same jump
// followed by sustained growth is.
func TestMemoryWarmupExcluded(t *testing.T) {
	start := time.Unix(1_700_000_000, 0)
	build := func(growthPerSec uint64) []model.MemSample {
		var mem []model.MemSample
		for i := 0; i < 40; i++ {
			b := uint64(10 << 20)
			if i >= 4 { // warm-up jump to 40 MiB within the first 10% of samples
				b = 40<<20 + uint64(i-4)*growthPerSec/2
			}
			mem = append(mem, model.MemSample{At: start.Add(time.Duration(i) * 500 * time.Millisecond), Bytes: b})
		}
		return mem
	}
	hasLeak := func(mem []model.MemSample) bool {
		for _, a := range Anomalies(nil, mem, 1, "s", "t", DefaultOptions()) {
			if a.Kind == model.AnMemoryLeak {
				return true
			}
		}
		return false
	}
	if hasLeak(build(0)) {
		t.Error("warm-up jump then plateau reported as leak")
	}
	if !hasLeak(build(1 << 20)) {
		t.Error("sustained 1 MiB/s growth after warm-up not reported")
	}
}
