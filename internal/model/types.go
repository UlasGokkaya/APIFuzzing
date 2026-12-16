// Package model holds the shared data contracts between apifuzz packages.
// Every other package depends on these types; change them deliberately.
package model

import (
	"net/http"
	"time"
)

// ---------- Spec (output of internal/spec) ----------

// ParamLocation is where a parameter lives in the request.
type ParamLocation string

const (
	InPath   ParamLocation = "path"
	InQuery  ParamLocation = "query"
	InHeader ParamLocation = "header"
	InBody   ParamLocation = "body" // top-level property of a JSON request body
)

// Schema is a simplified, JSON-schema-like description of a value.
type Schema struct {
	Type       string             `json:"type"`             // string, integer, number, boolean, array, object
	Format     string             `json:"format,omitempty"` // int32, int64, email, ...
	Minimum    *float64           `json:"minimum,omitempty"`
	Maximum    *float64           `json:"maximum,omitempty"`
	MinLength  *int               `json:"minLength,omitempty"`
	MaxLength  *int               `json:"maxLength,omitempty"`
	Enum       []any              `json:"enum,omitempty"`
	Items      *Schema            `json:"items,omitempty"`      // for arrays
	Properties map[string]*Schema `json:"properties,omitempty"` // for objects
	Required   []string           `json:"required,omitempty"`   // for objects
}

// Param is one input of an endpoint.
type Param struct {
	Name     string        `json:"name"`
	In       ParamLocation `json:"in"`
	Required bool          `json:"required"`
	Schema   *Schema       `json:"schema"`
}

// Endpoint is one operation (method + path) from the API spec.
type Endpoint struct {
	Method      string  `json:"method"` // upper-case: GET, POST, ...
	Path        string  `json:"path"`   // template, e.g. /items/{id}
	OperationID string  `json:"operationId,omitempty"`
	Params      []Param `json:"params"`         // path/query/header params
	Body        *Schema `json:"body,omitempty"` // JSON request body schema, nil if none
	ContentType string  `json:"contentType,omitempty"`
}

// Key returns "METHOD /path", used for grouping in stats and reports.
func (e Endpoint) Key() string { return e.Method + " " + e.Path }

// ---------- Fuzz cases (output of internal/generator) ----------

// Category labels which mutation family produced a case.
type Category string

const (
	CatValid     Category = "valid"     // baseline, schema-conforming
	CatBoundary  Category = "boundary"  // min-1, max+1, MaxInt64, empty, maxLength+1 ...
	CatType      Category = "type"      // wrong JSON type
	CatMalformed Category = "malformed" // broken JSON, wrong content-type, missing/extra fields
	CatOverflow  Category = "overflow"  // huge strings, unicode, NUL bytes, format strings
)

// FuzzCase is one concrete request to send. It is fully materialized so the
// runner does no generation work and a case can be replayed from the report.
type FuzzCase struct {
	ID          string            `json:"id"`       // stable: "<endpointKey>#<category>#<n>"
	Endpoint    string            `json:"endpoint"` // Endpoint.Key()
	Category    Category          `json:"category"`
	Description string            `json:"description"` // human readable, e.g. "age = MaxInt64+1"
	Method      string            `json:"method"`
	Path        string            `json:"path"` // concrete path, placeholders filled & URL-escaped
	Query       map[string]string `json:"query,omitempty"`
	Headers     map[string]string `json:"headers,omitempty"`
	Body        []byte            `json:"body,omitempty"` // raw bytes; may be intentionally invalid JSON
}

// Generator produces fuzz cases for an endpoint. Implementations must be
// deterministic for a given seed.
type Generator interface {
	Name() Category
	Generate(ep Endpoint, seed uint64) []FuzzCase
}

// ---------- Execution (output of internal/runner) ----------

// ErrorKind classifies transport-level failures (no HTTP response).
type ErrorKind string

const (
	ErrNone      ErrorKind = ""
	ErrTimeout   ErrorKind = "timeout"
	ErrConnReset ErrorKind = "conn_reset"
	ErrEOF       ErrorKind = "eof"
	ErrRefused   ErrorKind = "conn_refused"
	ErrOther     ErrorKind = "other"
)

// Result is the outcome of sending one FuzzCase once.
type Result struct {
	CaseID     string        `json:"caseId"`
	Endpoint   string        `json:"endpoint"`
	Category   Category      `json:"category"`
	StatusCode int           `json:"statusCode"` // 0 when ErrorKind != ErrNone
	Latency    time.Duration `json:"latencyNs"`
	BytesIn    int64         `json:"bytesIn"`
	ErrorKind  ErrorKind     `json:"errorKind,omitempty"`
	Error      string        `json:"error,omitempty"`
	StartedAt  time.Time     `json:"startedAt"`
}

// RunConfig configures the runner.
type RunConfig struct {
	Target      string        // base URL, e.g. http://localhost:8080
	Concurrency int           // number of worker goroutines
	Rate        float64       // max requests/sec overall; 0 = unlimited
	Timeout     time.Duration // per-request timeout
	Duration    time.Duration // total run time; 0 = send each case once
	Seed        uint64
	Client      *http.Client // optional; runner builds one if nil
}

// ---------- Monitoring (output of internal/monitor) ----------

// MemSample is one memory reading of the target process/container.
type MemSample struct {
	At    time.Time `json:"at"`
	Bytes uint64    `json:"bytes"`
}

// ---------- Analysis & report (internal/analyzer, internal/report) ----------

// LatencyStats summarizes a set of latencies.
type LatencyStats struct {
	Count int           `json:"count"`
	Min   time.Duration `json:"minNs"`
	Max   time.Duration `json:"maxNs"`
	Mean  time.Duration `json:"meanNs"`
	P50   time.Duration `json:"p50Ns"`
	P95   time.Duration `json:"p95Ns"`
	P99   time.Duration `json:"p99Ns"`
}

// GroupStats are stats for one endpoint or one category.
type GroupStats struct {
	Name        string         `json:"name"`
	Requests    int            `json:"requests"`
	StatusCodes map[int]int    `json:"statusCodes"`
	Errors      map[string]int `json:"errors"`       // ErrorKind -> count
	ServerErr   int            `json:"serverErrors"` // 5xx count
	Timeouts    int            `json:"timeouts"`
	ErrorRate   float64        `json:"errorRate"` // (5xx + transport errors) / requests
	Latency     LatencyStats   `json:"latency"`
}

// Severity of an anomaly.
type Severity string

const (
	SevLow      Severity = "low"
	SevMedium   Severity = "medium"
	SevHigh     Severity = "high"
	SevCritical Severity = "critical"
)

// AnomalyKind names an anomaly rule.
type AnomalyKind string

const (
	AnServerError  AnomalyKind = "server_error" // 5xx response
	AnTimeout      AnomalyKind = "timeout"
	AnTransport    AnomalyKind = "transport_error" // reset / EOF / refused
	AnLatencySpike AnomalyKind = "latency_spike"   // latency > p95 * k
	AnMemoryLeak   AnomalyKind = "memory_growth"   // sustained RSS growth
)

// Anomaly is one finding worth a human's attention.
type Anomaly struct {
	Kind        AnomalyKind `json:"kind"`
	Severity    Severity    `json:"severity"`
	Endpoint    string      `json:"endpoint,omitempty"`
	CaseID      string      `json:"caseId,omitempty"`
	CaseIDs     []string    `json:"caseIds,omitempty"` // all cases merged into this anomaly, sorted
	Category    Category    `json:"category,omitempty"`
	Description string      `json:"description"`
	Count       int         `json:"count"`               // occurrences merged into this anomaly
	Reproduce   string      `json:"reproduce,omitempty"` // CLI command to replay this case
}

// Report is the full output of a run; serialized to report.json and
// rendered to report.html.
type Report struct {
	Tool        string       `json:"tool"`
	Version     string       `json:"version"`
	StartedAt   time.Time    `json:"startedAt"`
	FinishedAt  time.Time    `json:"finishedAt"`
	Target      string       `json:"target"`
	SpecPath    string       `json:"specPath"`
	Seed        uint64       `json:"seed"`
	Concurrency int          `json:"concurrency"`
	Overall     GroupStats   `json:"overall"`
	ByEndpoint  []GroupStats `json:"byEndpoint"`
	ByCategory  []GroupStats `json:"byCategory"`
	Anomalies   []Anomaly    `json:"anomalies"` // sorted by severity desc, then count desc
	Memory      []MemSample  `json:"memory,omitempty"`
	Throughput  float64      `json:"throughputRps"`
	// LatencyHistogram: bucket upper bounds (ms) -> counts, for the HTML chart.
	HistogramBounds []float64 `json:"histogramBoundsMs"`
	HistogramCounts []int     `json:"histogramCounts"`
}

// Reporter writes a Report somewhere (file, stdout, ...).
type Reporter interface {
	Write(r *Report, outDir string) (path string, err error)
}
