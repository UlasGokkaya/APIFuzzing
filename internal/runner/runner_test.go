package runner

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"apifuzz/internal/model"
)

func makeCases(n int) []model.FuzzCase {
	cases := make([]model.FuzzCase, n)
	for i := range cases {
		cases[i] = model.FuzzCase{
			ID:       fmt.Sprintf("GET /items#valid#%d", i),
			Endpoint: "GET /items",
			Category: model.CatValid,
			Method:   http.MethodGet,
			Path:     fmt.Sprintf("/items/%d", i),
		}
	}
	return cases
}

func updateMax(dst *int64, v int64) {
	for {
		old := atomic.LoadInt64(dst)
		if v <= old || atomic.CompareAndSwapInt64(dst, old, v) {
			return
		}
	}
}

func TestRunEachCaseExactlyOnce(t *testing.T) {
	var hits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cases := makeCases(5)
	r := New(model.RunConfig{Target: srv.URL, Concurrency: 3, Timeout: 2 * time.Second})

	var mu sync.Mutex
	seen := make(map[string]int)
	results := r.Run(context.Background(), cases, func(res model.Result) {
		mu.Lock()
		seen[res.CaseID]++
		mu.Unlock()
	})

	if len(results) != len(cases) {
		t.Fatalf("got %d results, want %d", len(results), len(cases))
	}
	if got := atomic.LoadInt64(&hits); got != int64(len(cases)) {
		t.Fatalf("server hits = %d, want %d", got, len(cases))
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != len(cases) {
		t.Fatalf("onResult saw %d distinct cases, want %d", len(seen), len(cases))
	}
	for _, c := range cases {
		if seen[c.ID] != 1 {
			t.Fatalf("case %s reported %d times, want 1", c.ID, seen[c.ID])
		}
	}
}

func TestRunRespectsConcurrencyLimit(t *testing.T) {
	const concurrency = 4
	var inflight, maxInflight, hits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		cur := atomic.AddInt64(&inflight, 1)
		updateMax(&maxInflight, cur)
		time.Sleep(20 * time.Millisecond)
		atomic.AddInt64(&inflight, -1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cases := makeCases(12)
	r := New(model.RunConfig{Target: srv.URL, Concurrency: concurrency, Timeout: 2 * time.Second})
	results := r.Run(context.Background(), cases, nil)

	if len(results) != len(cases) {
		t.Fatalf("got %d results, want %d", len(results), len(cases))
	}
	if got := atomic.LoadInt64(&hits); got != int64(len(cases)) {
		t.Fatalf("server hits = %d, want %d", got, len(cases))
	}
	max := atomic.LoadInt64(&maxInflight)
	if max > concurrency {
		t.Fatalf("max in-flight = %d, exceeds concurrency %d", max, concurrency)
	}
	if max <= 1 {
		t.Fatalf("max in-flight = %d, expected real concurrency (>1)", max)
	}
}

func TestRunTimeoutClassification(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	r := New(model.RunConfig{Target: srv.URL, Concurrency: 1, Timeout: 50 * time.Millisecond})
	results := r.Run(context.Background(), makeCases(1), nil)
	if len(results) != 1 {
		t.Fatalf("got %d results, want 1", len(results))
	}
	if results[0].ErrorKind != model.ErrTimeout {
		t.Fatalf("ErrorKind = %q, want %q (err=%q)", results[0].ErrorKind, model.ErrTimeout, results[0].Error)
	}
	if results[0].StatusCode != 0 {
		t.Fatalf("StatusCode = %d, want 0 on transport error", results[0].StatusCode)
	}
}

func TestRunConnectionRefused(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	url := srv.URL
	srv.Close() // free the port so dialing is refused

	r := New(model.RunConfig{Target: url, Concurrency: 1, Timeout: time.Second})
	results := r.Run(context.Background(), makeCases(1), nil)
	if len(results) != 1 {
		t.Fatalf("got %d results, want 1", len(results))
	}
	if results[0].ErrorKind != model.ErrRefused {
		t.Fatalf("ErrorKind = %q, want %q (err=%q)", results[0].ErrorKind, model.ErrRefused, results[0].Error)
	}
}

func TestRunRecordsServerError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(w, "boom")
	}))
	defer srv.Close()

	r := New(model.RunConfig{Target: srv.URL, Concurrency: 1, Timeout: time.Second})
	results := r.Run(context.Background(), makeCases(1), nil)
	if len(results) != 1 {
		t.Fatalf("got %d results, want 1", len(results))
	}
	res := results[0]
	if res.ErrorKind != model.ErrNone {
		t.Fatalf("ErrorKind = %q, want none (err=%q)", res.ErrorKind, res.Error)
	}
	if res.StatusCode != http.StatusInternalServerError {
		t.Fatalf("StatusCode = %d, want 500", res.StatusCode)
	}
	if res.BytesIn != 4 {
		t.Fatalf("BytesIn = %d, want 4", res.BytesIn)
	}
	if res.Latency <= 0 {
		t.Fatalf("Latency = %v, want > 0", res.Latency)
	}
}

func TestRunDurationModeCyclesCases(t *testing.T) {
	var hits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cases := makeCases(2)
	r := New(model.RunConfig{
		Target:      srv.URL,
		Concurrency: 2,
		Timeout:     time.Second,
		Duration:    200 * time.Millisecond,
	})

	start := time.Now()
	results := r.Run(context.Background(), cases, nil)
	elapsed := time.Since(start)

	if elapsed > 1500*time.Millisecond {
		t.Fatalf("duration run took %v, expected < 1.5s", elapsed)
	}
	if got := int(atomic.LoadInt64(&hits)); got <= len(cases) {
		t.Fatalf("server hits = %d, expected more than len(cases)=%d", got, len(cases))
	}
	if len(results) != int(atomic.LoadInt64(&hits)) {
		t.Fatalf("got %d results but server saw %d hits", len(results), hits)
	}
}

func TestRunRateLimit(t *testing.T) {
	var hits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	r := New(model.RunConfig{
		Target:      srv.URL,
		Concurrency: 2,
		Timeout:     time.Second,
		Rate:        50,
		Duration:    time.Second,
	})

	results := r.Run(context.Background(), makeCases(1), nil)
	if n := len(results); n > 60 {
		t.Fatalf("got %d requests at rate 50/s over 1s, want <= ~60", n)
	}
	if n := len(results); n < 10 {
		t.Fatalf("got %d requests at rate 50/s over 1s, expected the run to make progress", n)
	}
}

func TestBuildRequestQueryHeadersBodyPath(t *testing.T) {
	type captured struct {
		method  string
		path    string
		rawPath string
		query   map[string]string
		header  string
		body    string
	}
	got := make(chan captured, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		q := map[string]string{}
		for k, v := range r.URL.Query() {
			q[k] = v[0]
		}
		got <- captured{
			method:  r.Method,
			path:    r.URL.Path,
			rawPath: r.URL.EscapedPath(),
			query:   q,
			header:  r.Header.Get("X-Test"),
			body:    string(body),
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c := model.FuzzCase{
		ID:       "POST /items/a%20b#valid#0",
		Endpoint: "POST /items/{id}",
		Category: model.CatValid,
		Method:   http.MethodPost,
		Path:     "/items/a%20b",
		Query:    map[string]string{"b": "2", "a": "1"},
		Headers:  map[string]string{"X-Test": "yes", "Content-Type": "application/json"},
		Body:     []byte(`{"x":1}`),
	}

	r := New(model.RunConfig{Target: srv.URL, Concurrency: 1, Timeout: time.Second})
	results := r.Run(context.Background(), []model.FuzzCase{c}, nil)
	if len(results) != 1 || results[0].ErrorKind != model.ErrNone {
		t.Fatalf("run failed: %+v", results)
	}

	select {
	case c := <-got:
		if c.method != http.MethodPost {
			t.Errorf("method = %q, want POST", c.method)
		}
		if c.path != "/items/a b" {
			t.Errorf("path = %q, want %q", c.path, "/items/a b")
		}
		if c.rawPath != "/items/a%20b" {
			t.Errorf("escaped path = %q, want %q", c.rawPath, "/items/a%20b")
		}
		if c.query["a"] != "1" || c.query["b"] != "2" {
			t.Errorf("query = %v, want a=1 b=2", c.query)
		}
		if c.header != "yes" {
			t.Errorf("X-Test header = %q, want yes", c.header)
		}
		if c.body != `{"x":1}` {
			t.Errorf("body = %q, want %q", c.body, `{"x":1}`)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server never received the request")
	}
}

func TestRunOnResultCalledOncePerResult(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	cases := makeCases(7)
	r := New(model.RunConfig{Target: srv.URL, Concurrency: 3, Timeout: time.Second})

	var calls int64
	results := r.Run(context.Background(), cases, func(model.Result) {
		atomic.AddInt64(&calls, 1)
	})
	if len(results) != len(cases) {
		t.Fatalf("got %d results, want %d", len(results), len(cases))
	}
	if got := atomic.LoadInt64(&calls); got != int64(len(results)) {
		t.Fatalf("onResult called %d times, want %d", got, len(results))
	}
}

func TestRunEmptyCases(t *testing.T) {
	r := New(model.RunConfig{Target: "http://127.0.0.1:1"})
	if got := r.Run(context.Background(), nil, nil); got != nil {
		t.Fatalf("Run(nil) = %v, want nil", got)
	}
}

func TestClassify(t *testing.T) {
	wrapped := func(err error) error { return fmt.Errorf("Get \"http://x\": %w", err) }
	timeoutErr := &fakeNetError{timeout: true}
	tests := []struct {
		name string
		err  error
		want model.ErrorKind
	}{
		{"nil", nil, model.ErrNone},
		{"deadline", wrapped(context.DeadlineExceeded), model.ErrTimeout},
		{"os deadline", os.ErrDeadlineExceeded, model.ErrTimeout},
		{"net timeout", timeoutErr, model.ErrTimeout},
		{"conn reset", wrapped(syscall.ECONNRESET), model.ErrConnReset},
		{"conn reset text", errors.New("read tcp: connection reset by peer"), model.ErrConnReset},
		{"eof", wrapped(io.EOF), model.ErrEOF},
		{"unexpected eof", wrapped(io.ErrUnexpectedEOF), model.ErrEOF},
		{"refused", wrapped(syscall.ECONNREFUSED), model.ErrRefused},
		{"other", errors.New("some other failure"), model.ErrOther},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Classify(tt.err, context.Background()); got != tt.want {
				t.Fatalf("Classify(%v) = %q, want %q", tt.err, got, tt.want)
			}
		})
	}
}

type fakeNetError struct{ timeout bool }

func (e *fakeNetError) Error() string   { return "fake network error" }
func (e *fakeNetError) Timeout() bool   { return e.timeout }
func (e *fakeNetError) Temporary() bool { return false }

func TestNewClientConfig(t *testing.T) {
	cfg := model.RunConfig{Concurrency: 7, Timeout: 3 * time.Second}
	c := NewClient(cfg)
	if c.Timeout != cfg.Timeout {
		t.Fatalf("client timeout = %v, want %v", c.Timeout, cfg.Timeout)
	}
	tr, ok := c.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport = %T, want *http.Transport", c.Transport)
	}
	if tr.MaxIdleConnsPerHost != cfg.Concurrency {
		t.Fatalf("MaxIdleConnsPerHost = %d, want %d", tr.MaxIdleConnsPerHost, cfg.Concurrency)
	}
	if tr.MaxConnsPerHost != 0 {
		t.Fatalf("MaxConnsPerHost = %d, want 0", tr.MaxConnsPerHost)
	}
	if !tr.DisableCompression {
		t.Fatal("DisableCompression = false, want true")
	}
	if err := c.CheckRedirect(&http.Request{}, nil); !errors.Is(err, http.ErrUseLastResponse) {
		t.Fatalf("CheckRedirect = %v, want http.ErrUseLastResponse", err)
	}
}

func TestNewDefaults(t *testing.T) {
	r := New(model.RunConfig{})
	if r.cfg.Concurrency != defaultConcurrency {
		t.Fatalf("Concurrency = %d, want %d", r.cfg.Concurrency, defaultConcurrency)
	}
	if r.cfg.Timeout != defaultTimeout {
		t.Fatalf("Timeout = %v, want %v", r.cfg.Timeout, defaultTimeout)
	}
	if r.limiter != nil {
		t.Fatal("limiter should be nil when Rate <= 0")
	}
	if r.client == nil {
		t.Fatal("client should be non-nil")
	}
}

func TestBuildRequestEscapedPathSurvives(t *testing.T) {
	c := model.FuzzCase{
		ID:     "GET /x#overflow#0",
		Method: http.MethodGet,
		Path:   "/x/%00%ff",
		Query:  map[string]string{"z": "last", "a": "first"},
	}
	req, err := BuildRequest(context.Background(), "http://example.com/", c)
	if err != nil {
		t.Fatalf("BuildRequest: %v", err)
	}
	if req.URL.Host != "example.com" {
		t.Fatalf("host = %q, want example.com", req.URL.Host)
	}
	if req.URL.EscapedPath() != "/x/%00%ff" {
		t.Fatalf("escaped path = %q, want /x/%%00%%ff", req.URL.EscapedPath())
	}
	if req.URL.RawQuery != "a=first&z=last" {
		t.Fatalf("RawQuery = %q, want sorted a=first&z=last", req.URL.RawQuery)
	}
	if !strings.HasPrefix(req.URL.String(), "http://example.com/x/") {
		t.Fatalf("URL = %q", req.URL.String())
	}
}
