package monitor

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func startFakeDocker(t *testing.T, handler http.Handler) string {
	t.Helper()
	socket := filepath.Join(t.TempDir(), "d.sock")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	ts := httptest.NewUnstartedServer(handler)
	ts.Listener = ln
	ts.Start()
	t.Cleanup(ts.Close)
	return socket
}

func TestDockerSample(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("method = %s, want GET", r.Method)
		}
		if r.URL.Query().Get("stream") != "false" || r.URL.Query().Get("one-shot") != "true" {
			t.Errorf("unexpected query: %s", r.URL.RawQuery)
		}
		switch r.URL.Path {
		case "/containers/v2/stats":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"memory_stats":{"usage":1000,"stats":{"inactive_file":200,"cache":999}}}`)
		case "/containers/v1/stats":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"memory_stats":{"usage":1000,"stats":{"total_inactive_file":300,"cache":999}}}`)
		default:
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `{"message":"No such container: missing"}`)
		}
	})
	socket := startFakeDocker(t, handler)

	t.Run("cgroup v2", func(t *testing.T) {
		d := Docker{Container: "v2", SocketPath: socket}
		got, err := d.Sample(context.Background())
		if err != nil {
			t.Fatalf("Sample: %v", err)
		}
		if got != 800 {
			t.Fatalf("Sample = %d, want 800", got)
		}
	})

	t.Run("cgroup v1", func(t *testing.T) {
		d := Docker{Container: "v1", SocketPath: socket}
		got, err := d.Sample(context.Background())
		if err != nil {
			t.Fatalf("Sample: %v", err)
		}
		if got != 700 {
			t.Fatalf("Sample = %d, want 700", got)
		}
	})

	t.Run("not found", func(t *testing.T) {
		d := Docker{Container: "missing", SocketPath: socket}
		_, err := d.Sample(context.Background())
		if err == nil {
			t.Fatal("Sample succeeded, want error")
		}
		if !strings.Contains(err.Error(), "404") {
			t.Errorf("error %q does not include status 404", err)
		}
		if !strings.Contains(strings.ToLower(err.Error()), "no such container") {
			t.Errorf("error %q does not include body snippet", err)
		}
	})
}

func TestProcSample(t *testing.T) {
	p := Proc{PID: os.Getpid()}
	got, err := p.Sample(context.Background())
	if err != nil {
		t.Fatalf("Sample: %v", err)
	}
	if got == 0 {
		t.Fatal("Sample = 0, want > 0")
	}
}

type countingSampler struct {
	n atomic.Uint64
}

func (s *countingSampler) Sample(ctx context.Context) (uint64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	n := s.n.Add(1)
	return n * 1000, nil
}

func TestRecorderSampleAndStopIdempotent(t *testing.T) {
	s := &countingSampler{}
	r := Start(context.Background(), s, 10*time.Millisecond)
	time.Sleep(120 * time.Millisecond)

	samples := r.Stop()
	if len(samples) < 5 {
		t.Fatalf("got %d samples, want >= 5", len(samples))
	}
	for i := range samples {
		if i > 0 {
			if samples[i].At.Before(samples[i-1].At) {
				t.Errorf("sample %d out of time order", i)
			}
			if samples[i].Bytes <= samples[i-1].Bytes {
				t.Errorf("sample %d bytes %d not increasing after %d", i, samples[i].Bytes, samples[i-1].Bytes)
			}
		}
		if samples[i].Bytes == 0 {
			t.Errorf("sample %d has zero bytes", i)
		}
	}
	if r.Errors() != 0 {
		t.Errorf("Errors = %d, want 0", r.Errors())
	}
	if r.LastError() != nil {
		t.Errorf("LastError = %v, want nil", r.LastError())
	}

	// Second Stop returns the same samples, and sampling has stopped.
	time.Sleep(30 * time.Millisecond)
	again := r.Stop()
	if len(again) != len(samples) {
		t.Fatalf("second Stop returned %d samples, want %d", len(again), len(samples))
	}
	for i := range samples {
		if again[i] != samples[i] {
			t.Errorf("sample %d differs on second Stop: %+v vs %+v", i, again[i], samples[i])
		}
	}

	// Concurrent Stop calls are safe and return the same result.
	var wg sync.WaitGroup
	results := make([][]int, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i] = []int{len(r.Stop())}
		}(i)
	}
	wg.Wait()
	for i, res := range results {
		if res[0] != len(samples) {
			t.Errorf("concurrent Stop %d returned %d samples, want %d", i, res[0], len(samples))
		}
	}
}

type flakySampler struct {
	n atomic.Uint64
}

var errFlaky = errors.New("boom")

func (s *flakySampler) Sample(ctx context.Context) (uint64, error) {
	n := s.n.Add(1)
	if n%3 == 0 {
		return 0, errFlaky
	}
	return n * 100, nil
}

func TestRecorderHandlesErrors(t *testing.T) {
	s := &flakySampler{}
	r := Start(context.Background(), s, 10*time.Millisecond)

	readerDone := make(chan struct{})
	var readerWG sync.WaitGroup
	readerWG.Add(1)
	go func() {
		defer readerWG.Done()
		for {
			select {
			case <-readerDone:
				return
			default:
				_ = r.Errors()
				_ = r.LastError()
				time.Sleep(time.Millisecond)
			}
		}
	}()

	time.Sleep(120 * time.Millisecond)
	close(readerDone)
	readerWG.Wait()
	samples := r.Stop()

	if r.Errors() < 1 {
		t.Errorf("Errors = %d, want >= 1", r.Errors())
	}
	if !errors.Is(r.LastError(), errFlaky) {
		t.Errorf("LastError = %v, want %v", r.LastError(), errFlaky)
	}
	if len(samples) < 2 {
		t.Errorf("got %d samples, want >= 2 (sampling should continue after errors)", len(samples))
	}
	for i := 1; i < len(samples); i++ {
		if samples[i].Bytes <= samples[i-1].Bytes {
			t.Errorf("sample %d bytes %d not increasing after %d", i, samples[i].Bytes, samples[i-1].Bytes)
		}
	}
}

func TestRecorderStopsOnContextCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	s := &countingSampler{}
	r := Start(ctx, s, 10*time.Millisecond)
	time.Sleep(40 * time.Millisecond)
	cancel()
	samples := r.Stop()
	if len(samples) == 0 {
		t.Fatal("expected at least the immediate sample")
	}
}
