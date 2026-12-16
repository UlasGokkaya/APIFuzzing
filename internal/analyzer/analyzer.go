// Package analyzer computes latency, error, histogram, and anomaly statistics
// from run results and memory samples.
package analyzer

import (
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"apifuzz/internal/model"
)

// Options tunes anomaly detection thresholds.
type Options struct {
	LatencyK             float64
	MemGrowthBytesPerSec float64
	MinMemSamples        int
	MaxSpikesReported    int
}

// DefaultOptions returns the default analysis thresholds.
func DefaultOptions() Options {
	return Options{
		LatencyK:             3,
		MemGrowthBytesPerSec: 256 << 10, // 256 KiB/s sustained after warm-up
		MinMemSamples:        5,
		MaxSpikesReported:    20,
	}
}

// Latency summarizes a set of latencies.
func Latency(ds []time.Duration) model.LatencyStats {
	if len(ds) == 0 {
		return model.LatencyStats{}
	}
	sorted := make([]time.Duration, len(ds))
	copy(sorted, ds)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })

	var sum time.Duration
	for _, d := range sorted {
		sum += d
	}
	n := len(sorted)
	return model.LatencyStats{
		Count: n,
		Min:   sorted[0],
		Max:   sorted[n-1],
		Mean:  sum / time.Duration(n),
		P50:   percentile(sorted, 50),
		P95:   percentile(sorted, 95),
		P99:   percentile(sorted, 99),
	}
}

// percentile returns the nearest-rank percentile from an already-sorted slice.
func percentile(sorted []time.Duration, p float64) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	rank := int(math.Ceil(p / 100 * float64(len(sorted))))
	if rank < 1 {
		rank = 1
	}
	if rank > len(sorted) {
		rank = len(sorted)
	}
	return sorted[rank-1]
}

// Group computes statistics for a named group of results.
func Group(name string, rs []model.Result) model.GroupStats {
	gs := model.GroupStats{
		Name:        name,
		Requests:    len(rs),
		StatusCodes: make(map[int]int),
		Errors:      make(map[string]int),
	}
	var latencies []time.Duration
	errorCount := 0
	for _, r := range rs {
		if r.StatusCode > 0 {
			gs.StatusCodes[r.StatusCode]++
		}
		if r.ErrorKind != model.ErrNone {
			gs.Errors[string(r.ErrorKind)]++
			errorCount++
		}
		if r.StatusCode >= 500 && r.StatusCode <= 599 {
			gs.ServerErr++
		}
		if r.ErrorKind == model.ErrTimeout {
			gs.Timeouts++
		}
		if r.ErrorKind == model.ErrNone {
			latencies = append(latencies, r.Latency)
		}
	}
	if gs.Requests > 0 {
		gs.ErrorRate = float64(gs.ServerErr+errorCount) / float64(gs.Requests)
	}
	gs.Latency = Latency(latencies)
	return gs
}

var histogramUpperBoundsMs = []float64{1, 2, 5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000}

// Histogram returns fixed latency bucket upper bounds in milliseconds and
// counts for results without transport errors. The final bound is emitted as
// math.MaxFloat64 so it JSON-encodes as a finite number.
func Histogram(rs []model.Result) (boundsMs []float64, counts []int) {
	boundsMs = make([]float64, 0, len(histogramUpperBoundsMs)+1)
	boundsMs = append(boundsMs, histogramUpperBoundsMs...)
	boundsMs = append(boundsMs, math.MaxFloat64)
	counts = make([]int, len(boundsMs))
	for _, r := range rs {
		if r.ErrorKind != model.ErrNone {
			continue
		}
		ms := float64(r.Latency) / float64(time.Millisecond)
		idx := len(boundsMs) - 1
		for i, bound := range boundsMs {
			if ms <= bound {
				idx = i
				break
			}
		}
		counts[idx]++
	}
	return boundsMs, counts
}

// anomalyKey groups results that belong to the same reported anomaly.
// errKind is only set for transport errors, which merge per error kind.
type anomalyKey struct {
	endpoint string
	category model.Category
	errKind  model.ErrorKind
}

// anomalyAgg accumulates the occurrences and distinct cases of one group.
type anomalyAgg struct {
	count       int
	cases       map[string]struct{}
	statusCodes map[int]struct{}
	maxLat      time.Duration
}

func newAnomalyAgg() *anomalyAgg {
	return &anomalyAgg{
		cases:       make(map[string]struct{}),
		statusCodes: make(map[int]struct{}),
	}
}

func (a *anomalyAgg) add(caseID string) {
	a.count++
	a.cases[caseID] = struct{}{}
}

func (a *anomalyAgg) addStatus(code int) {
	a.statusCodes[code] = struct{}{}
}

// caseIDs returns the distinct case IDs of the group, sorted.
func (a *anomalyAgg) caseIDs() []string {
	ids := make([]string, 0, len(a.cases))
	for id := range a.cases {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// statusList renders the seen status codes as "500" or "500/503".
func (a *anomalyAgg) statusList() string {
	codes := make([]int, 0, len(a.statusCodes))
	for c := range a.statusCodes {
		codes = append(codes, c)
	}
	sort.Ints(codes)
	parts := make([]string, len(codes))
	for i, c := range codes {
		parts[i] = strconv.Itoa(c)
	}
	return strings.Join(parts, "/")
}

// sortedKeys returns the group keys in a deterministic order.
func sortedKeys(m map[anomalyKey]*anomalyAgg) []anomalyKey {
	keys := make([]anomalyKey, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].endpoint != keys[j].endpoint {
			return keys[i].endpoint < keys[j].endpoint
		}
		if keys[i].category != keys[j].category {
			return keys[i].category < keys[j].category
		}
		return keys[i].errKind < keys[j].errKind
	})
	return keys
}

// mergedAnomaly builds an anomaly for a group. CaseID and Reproduce refer to
// the first case ID for backwards compatibility; CaseIDs holds all of them.
func mergedAnomaly(kind model.AnomalyKind, sev model.Severity, k anomalyKey, desc string, count int, ids []string, reproduce func(string) string) model.Anomaly {
	a := model.Anomaly{
		Kind:        kind,
		Severity:    sev,
		Endpoint:    k.endpoint,
		Category:    k.category,
		Description: desc,
		Count:       count,
		CaseIDs:     ids,
	}
	if len(ids) > 0 {
		a.CaseID = ids[0]
		a.Reproduce = reproduce(ids[0])
	}
	return a
}

// Anomalies detects notable failures and latency/memory issues in a run.
func Anomalies(rs []model.Result, mem []model.MemSample, seed uint64, specPath, target string, o Options) []model.Anomaly {
	if o.MaxSpikesReported <= 0 {
		o.MaxSpikesReported = DefaultOptions().MaxSpikesReported
	}
	if o.MinMemSamples <= 0 {
		o.MinMemSamples = DefaultOptions().MinMemSamples
	}
	if o.LatencyK <= 0 {
		o.LatencyK = DefaultOptions().LatencyK
	}
	if o.MemGrowthBytesPerSec <= 0 {
		o.MemGrowthBytesPerSec = DefaultOptions().MemGrowthBytesPerSec
	}
	reproduce := func(caseID string) string {
		return fmt.Sprintf("apifuzz replay --spec %s --target %s --seed %d --case '%s'", specPath, target, seed, caseID)
	}

	var anomalies []model.Anomaly

	serverAggs := make(map[anomalyKey]*anomalyAgg)
	timeoutAggs := make(map[anomalyKey]*anomalyAgg)
	transportAggs := make(map[anomalyKey]*anomalyAgg)

	for _, r := range rs {
		switch {
		case r.ErrorKind == model.ErrTimeout:
			k := anomalyKey{endpoint: r.Endpoint, category: r.Category}
			a := timeoutAggs[k]
			if a == nil {
				a = newAnomalyAgg()
				timeoutAggs[k] = a
			}
			a.add(r.CaseID)
		case r.ErrorKind != model.ErrNone:
			k := anomalyKey{endpoint: r.Endpoint, category: r.Category, errKind: r.ErrorKind}
			a := transportAggs[k]
			if a == nil {
				a = newAnomalyAgg()
				transportAggs[k] = a
			}
			a.add(r.CaseID)
		case r.StatusCode >= 500 && r.StatusCode <= 599:
			k := anomalyKey{endpoint: r.Endpoint, category: r.Category}
			a := serverAggs[k]
			if a == nil {
				a = newAnomalyAgg()
				serverAggs[k] = a
			}
			a.add(r.CaseID)
			a.addStatus(r.StatusCode)
		}
	}

	for _, k := range sortedKeys(serverAggs) {
		a := serverAggs[k]
		ids := a.caseIDs()
		sev := model.SevHigh
		if a.count >= 3 {
			sev = model.SevCritical
		}
		desc := fmt.Sprintf("HTTP %s on %s (%s): %d case(s), %d response(s)",
			a.statusList(), k.endpoint, k.category, len(ids), a.count)
		anomalies = append(anomalies, mergedAnomaly(model.AnServerError, sev, k, desc, a.count, ids, reproduce))
	}

	for _, k := range sortedKeys(timeoutAggs) {
		a := timeoutAggs[k]
		ids := a.caseIDs()
		desc := fmt.Sprintf("Timeout on %s (%s): %d case(s), %d request(s)",
			k.endpoint, k.category, len(ids), a.count)
		anomalies = append(anomalies, mergedAnomaly(model.AnTimeout, model.SevHigh, k, desc, a.count, ids, reproduce))
	}

	for _, k := range sortedKeys(transportAggs) {
		a := transportAggs[k]
		ids := a.caseIDs()
		sev := model.SevMedium
		if k.errKind == model.ErrRefused {
			sev = model.SevCritical
		}
		desc := fmt.Sprintf("%s on %s (%s): %d case(s), %d request(s)",
			k.errKind, k.endpoint, k.category, len(ids), a.count)
		anomalies = append(anomalies, mergedAnomaly(model.AnTransport, sev, k, desc, a.count, ids, reproduce))
	}

	// Latency spikes relative to the overall p95 of successful results. p95 (not
	// p99) is the baseline so that a handful of pathological requests in a small
	// run cannot hide themselves by becoming the p99.
	var successful []time.Duration
	for _, r := range rs {
		if r.ErrorKind == model.ErrNone {
			successful = append(successful, r.Latency)
		}
	}
	if len(successful) > 0 {
		p95 := Latency(successful).P95
		threshold := time.Duration(float64(p95) * o.LatencyK)
		spikeMin := 50 * time.Millisecond
		spikes := make(map[anomalyKey]*anomalyAgg)
		for _, r := range rs {
			if r.ErrorKind != model.ErrNone {
				continue
			}
			if r.Latency > threshold && r.Latency > spikeMin {
				k := anomalyKey{endpoint: r.Endpoint, category: r.Category}
				a := spikes[k]
				if a == nil {
					a = newAnomalyAgg()
					spikes[k] = a
				}
				a.add(r.CaseID)
				if r.Latency > a.maxLat {
					a.maxLat = r.Latency
				}
			}
		}
		// Keep the grouped anomalies with the highest maximum latency; the
		// report cap applies to anomalies, not to individual spike requests.
		keys := sortedKeys(spikes)
		sort.Slice(keys, func(i, j int) bool {
			ai, aj := spikes[keys[i]], spikes[keys[j]]
			if ai.maxLat != aj.maxLat {
				return ai.maxLat > aj.maxLat
			}
			if keys[i].endpoint != keys[j].endpoint {
				return keys[i].endpoint < keys[j].endpoint
			}
			return keys[i].category < keys[j].category
		})
		if len(keys) > o.MaxSpikesReported {
			keys = keys[:o.MaxSpikesReported]
		}
		thrMs := float64(threshold) / float64(time.Millisecond)
		for _, k := range keys {
			a := spikes[k]
			ids := a.caseIDs()
			ms := float64(a.maxLat) / float64(time.Millisecond)
			desc := fmt.Sprintf("Latency spike on %s (%s): max %.1f ms over threshold %.1f ms, %d case(s)",
				k.endpoint, k.category, ms, thrMs, len(ids))
			anomalies = append(anomalies, mergedAnomaly(model.AnLatencySpike, model.SevMedium, k, desc, a.count, ids, reproduce))
		}
	}

	// Memory growth via least-squares slope over the steady-state samples.
	// The first 20% of samples are treated as warm-up (heap growth, connection
	// pools, caches) and excluded; growth must also be at least 10% relative to
	// the steady-state start so tiny absolute wobbles on small heaps are ignored.
	if len(mem) >= o.MinMemSamples {
		steady := mem[len(mem)/5:]
		if len(steady) < 2 {
			steady = mem
		}
		first, last := steady[0].Bytes, steady[len(steady)-1].Bytes
		relGrowth := 0.0
		if first > 0 {
			relGrowth = (float64(last) - float64(first)) / float64(first)
		}
		if slope, ok := memorySlope(steady); ok && slope > o.MemGrowthBytesPerSec && relGrowth >= 0.10 {
			const mib = 1024 * 1024
			anomalies = append(anomalies, model.Anomaly{
				Kind:     model.AnMemoryLeak,
				Severity: model.SevHigh,
				Description: fmt.Sprintf("memory grew from %.2f MiB to %.2f MiB after warm-up (+%.0f%%, %.2f MiB/s sustained)",
					float64(first)/mib, float64(last)/mib, relGrowth*100, slope/mib),
				Count: 1,
			})
		}
	}

	sort.SliceStable(anomalies, func(i, j int) bool {
		ri, rj := severityRank(anomalies[i].Severity), severityRank(anomalies[j].Severity)
		if ri != rj {
			return ri < rj
		}
		if anomalies[i].Count != anomalies[j].Count {
			return anomalies[i].Count > anomalies[j].Count
		}
		if anomalies[i].CaseID != anomalies[j].CaseID {
			return anomalies[i].CaseID < anomalies[j].CaseID
		}
		if anomalies[i].Kind != anomalies[j].Kind {
			return anomalies[i].Kind < anomalies[j].Kind
		}
		return anomalies[i].Endpoint < anomalies[j].Endpoint
	})
	return anomalies
}

func memorySlope(mem []model.MemSample) (float64, bool) {
	if len(mem) < 2 {
		return 0, false
	}
	t0 := mem[0].At
	n := float64(len(mem))
	var sumX, sumY float64
	for _, s := range mem {
		sumX += s.At.Sub(t0).Seconds()
		sumY += float64(s.Bytes)
	}
	meanX := sumX / n
	meanY := sumY / n
	var num, den float64
	for _, s := range mem {
		x := s.At.Sub(t0).Seconds() - meanX
		y := float64(s.Bytes) - meanY
		num += x * y
		den += x * x
	}
	if den == 0 {
		return 0, false
	}
	return num / den, true
}

func severityRank(s model.Severity) int {
	switch s {
	case model.SevCritical:
		return 0
	case model.SevHigh:
		return 1
	case model.SevMedium:
		return 2
	case model.SevLow:
		return 3
	default:
		return 4
	}
}

// Build assembles a complete report from results, memory samples, and run metadata.
func Build(rs []model.Result, mem []model.MemSample, meta model.Report, o Options) *model.Report {
	rep := &model.Report{
		Tool:        meta.Tool,
		Version:     meta.Version,
		StartedAt:   meta.StartedAt,
		FinishedAt:  meta.FinishedAt,
		Target:      meta.Target,
		SpecPath:    meta.SpecPath,
		Seed:        meta.Seed,
		Concurrency: meta.Concurrency,
		Overall:     Group("overall", rs),
		Memory:      mem,
	}
	byEndpoint := make(map[string][]model.Result)
	byCategory := make(map[string][]model.Result)
	for _, r := range rs {
		byEndpoint[r.Endpoint] = append(byEndpoint[r.Endpoint], r)
		cat := string(r.Category)
		byCategory[cat] = append(byCategory[cat], r)
	}
	endpointNames := make([]string, 0, len(byEndpoint))
	for name := range byEndpoint {
		endpointNames = append(endpointNames, name)
	}
	sort.Strings(endpointNames)
	for _, name := range endpointNames {
		rep.ByEndpoint = append(rep.ByEndpoint, Group(name, byEndpoint[name]))
	}
	categoryNames := make([]string, 0, len(byCategory))
	for name := range byCategory {
		categoryNames = append(categoryNames, name)
	}
	sort.Strings(categoryNames)
	for _, name := range categoryNames {
		rep.ByCategory = append(rep.ByCategory, Group(name, byCategory[name]))
	}
	rep.Anomalies = Anomalies(rs, mem, meta.Seed, meta.SpecPath, meta.Target, o)
	rep.HistogramBounds, rep.HistogramCounts = Histogram(rs)
	if dur := meta.FinishedAt.Sub(meta.StartedAt).Seconds(); dur > 0 {
		rep.Throughput = float64(len(rs)) / dur
	}
	return rep
}
