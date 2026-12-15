// Package runner executes fuzz cases against a target concurrently.
//
// It is intentionally free of generation and analysis logic: it takes fully
// materialized model.FuzzCase values, sends them with a bounded worker pool,
// optionally paced by a rate limiter and bounded by a total run duration, and
// reports one model.Result per request.
package runner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/time/rate"

	"apifuzz/internal/model"
)

const (
	defaultConcurrency = 10
	defaultTimeout     = 5 * time.Second

	// maxBodyBytes caps how much of a response body is drained and counted.
	// Bodies larger than this are truncated for accounting purposes.
	maxBodyBytes = 10 << 20 // 10 MiB
)

// NewClient builds the HTTP client used for a run.
//
// The transport keeps enough idle connections for the configured concurrency
// and never limits total connections per host (MaxConnsPerHost = 0) so that
// the worker pool, not the transport, is the concurrency bound. Compression is
// disabled so that BytesIn reflects bytes actually sent by the target.
func NewClient(cfg model.RunConfig) *http.Client {
	conc := cfg.Concurrency
	if conc <= 0 {
		conc = defaultConcurrency
	}

	tr := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   30 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          2 * conc,
		MaxIdleConnsPerHost:   conc,
		MaxConnsPerHost:       0,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		DisableCompression:    true,
	}

	return &http.Client{
		Transport: tr,
		Timeout:   cfg.Timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// BuildRequest turns a fully materialized fuzz case into an *http.Request.
//
// c.Path is expected to already be URL-escaped; it is appended verbatim to the
// base URL. Query values are merged into any query already present on the base
// URL and encoded in sorted order. If the combined URL cannot be parsed (for
// example because of stray percent signs), the request falls back to carrying
// the path in url.URL.Opaque so the bytes still reach the server unchanged.
func BuildRequest(ctx context.Context, base string, c model.FuzzCase) (*http.Request, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	method := c.Method
	if method == "" {
		method = http.MethodGet
	}

	var body io.Reader
	if len(c.Body) > 0 {
		body = bytes.NewReader(c.Body)
	}

	raw := strings.TrimRight(base, "/") + c.Path
	u, err := url.Parse(raw)
	if err == nil {
		mergeQuery(u, c.Query)
		req, rerr := http.NewRequestWithContext(ctx, method, u.String(), body)
		if rerr != nil {
			return nil, rerr
		}
		applyHeaders(req, c.Headers)
		return req, nil
	}

	// Fallback: parse the base only and smuggle the (already escaped) path
	// through Opaque, which net/http writes verbatim into the request line.
	bu, berr := url.Parse(base)
	if berr != nil {
		return nil, fmt.Errorf("runner: parse base %q: %w", base, berr)
	}
	mergeQuery(bu, c.Query)
	req, rerr := http.NewRequestWithContext(ctx, method, bu.String(), body)
	if rerr != nil {
		return nil, rerr
	}
	req.URL.Opaque = c.Path
	req.URL.Path = ""
	req.URL.RawPath = ""
	applyHeaders(req, c.Headers)
	return req, nil
}

// mergeQuery merges q into the URL's query. url.Values.Encode sorts keys, so
// the resulting RawQuery is deterministic.
func mergeQuery(u *url.URL, q map[string]string) {
	if len(q) == 0 {
		return
	}
	vals := u.Query()
	for k, v := range q {
		vals.Set(k, v)
	}
	u.RawQuery = vals.Encode()
}

func applyHeaders(req *http.Request, headers map[string]string) {
	for k, v := range headers {
		if strings.EqualFold(k, "Host") {
			req.Host = v
			continue
		}
		req.Header.Set(k, v)
	}
}

// Classify maps a transport-level error to a model.ErrorKind. ctx is the
// request context; it is consulted to recognize deadline expiry even when the
// returned error only reports a generic cancellation.
func Classify(err error, ctx context.Context) model.ErrorKind {
	if err == nil {
		return model.ErrNone
	}

	if errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, os.ErrDeadlineExceeded) ||
		(ctx != nil && errors.Is(ctx.Err(), context.DeadlineExceeded)) {
		return model.ErrTimeout
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return model.ErrTimeout
	}

	if errors.Is(err, syscall.ECONNRESET) ||
		strings.Contains(strings.ToLower(err.Error()), "connection reset") {
		return model.ErrConnReset
	}

	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return model.ErrEOF
	}

	if errors.Is(err, syscall.ECONNREFUSED) ||
		strings.Contains(strings.ToLower(err.Error()), "connection refused") {
		return model.ErrRefused
	}

	return model.ErrOther
}

// Runner sends fuzz cases concurrently.
type Runner struct {
	cfg     model.RunConfig
	client  *http.Client
	limiter *rate.Limiter // nil when cfg.Rate <= 0
}

// New creates a Runner, applying defaults for zero-valued concurrency and
// timeout. An explicitly supplied cfg.Client is used as-is.
func New(cfg model.RunConfig) *Runner {
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = defaultConcurrency
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = defaultTimeout
	}

	client := cfg.Client
	if client == nil {
		client = NewClient(cfg)
	}

	var limiter *rate.Limiter
	if cfg.Rate > 0 {
		// Burst of one keeps pacing smooth; a larger burst would let the run
		// exceed the configured average rate over short windows.
		limiter = rate.NewLimiter(rate.Limit(cfg.Rate), 1)
	}

	return &Runner{cfg: cfg, client: client, limiter: limiter}
}

// Run sends every case according to the run configuration and returns all
// results. With cfg.Duration == 0 each case is sent exactly once. With
// cfg.Duration > 0 the cases are cycled round-robin until the duration elapses
// or ctx is cancelled; requests already in flight are allowed to finish under
// their own per-request timeout, which is derived from ctx (not from the
// duration deadline).
//
// onResult, when non-nil, is invoked once per result from the collector
// goroutine.
func (r *Runner) Run(ctx context.Context, cases []model.FuzzCase, onResult func(model.Result)) []model.Result {
	if len(cases) == 0 {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	conc := r.cfg.Concurrency
	if conc <= 0 {
		conc = defaultConcurrency
	}
	timeout := r.cfg.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	client := r.client
	if client == nil {
		client = NewClient(r.cfg)
	}

	jobs := make(chan model.FuzzCase)
	results := make(chan model.Result)

	// Collector: the only goroutine that appends to the slice, so no mutex is
	// needed and onResult observes results in completion order.
	var collected []model.Result
	collectorDone := make(chan struct{})
	go func() {
		defer close(collectorDone)
		for res := range results {
			collected = append(collected, res)
			if onResult != nil {
				onResult(res)
			}
		}
	}()

	var wg sync.WaitGroup
	wg.Add(conc)
	for i := 0; i < conc; i++ {
		go func() {
			defer wg.Done()
			for c := range jobs {
				results <- r.execute(ctx, client, timeout, c)
			}
		}()
	}

	// Producer: paces with the limiter and cycles cases when a duration is set.
	produceCtx := ctx
	if r.cfg.Duration > 0 {
		var cancel context.CancelFunc
		produceCtx, cancel = context.WithTimeout(ctx, r.cfg.Duration)
		defer cancel()
	}

	go func() {
		defer close(jobs)
		for i := 0; ; i++ {
			if r.cfg.Duration == 0 && i >= len(cases) {
				return
			}
			c := cases[i%len(cases)]

			if r.limiter != nil {
				if err := r.limiter.Wait(produceCtx); err != nil {
					return
				}
			}

			select {
			case jobs <- c:
			case <-produceCtx.Done():
				return
			}
		}
	}()

	go func() {
		wg.Wait()
		close(results)
	}()

	<-collectorDone
	return collected
}

// execute sends one case and fills its result. Latency covers the request and
// draining the response body.
func (r *Runner) execute(parent context.Context, client *http.Client, timeout time.Duration, c model.FuzzCase) model.Result {
	res := model.Result{
		CaseID:    c.ID,
		Endpoint:  c.Endpoint,
		Category:  c.Category,
		StartedAt: time.Now(),
	}

	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()

	req, err := BuildRequest(ctx, r.cfg.Target, c)
	if err != nil {
		res.Latency = time.Since(res.StartedAt)
		res.ErrorKind = model.ErrOther
		res.Error = err.Error()
		return res
	}

	resp, err := client.Do(req)
	if err != nil {
		res.Latency = time.Since(res.StartedAt)
		res.ErrorKind = Classify(err, ctx)
		res.Error = err.Error()
		return res
	}

	n, readErr := io.Copy(io.Discard, io.LimitReader(resp.Body, maxBodyBytes))
	_ = resp.Body.Close()
	res.Latency = time.Since(res.StartedAt)
	res.BytesIn = n

	if readErr != nil {
		res.ErrorKind = Classify(readErr, ctx)
		res.Error = readErr.Error()
		return res
	}

	res.StatusCode = resp.StatusCode
	return res
}
