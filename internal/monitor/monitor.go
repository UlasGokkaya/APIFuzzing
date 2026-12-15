// Package monitor samples memory usage of a target: a Docker container or a
// local process, and records samples over time.
package monitor

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"apifuzz/internal/model"
)

// Sampler reports current memory usage in bytes.
type Sampler interface {
	Sample(ctx context.Context) (uint64, error)
}

// Docker samples a Docker container's memory usage through the Docker Engine
// API over a unix socket.
type Docker struct {
	Container  string
	SocketPath string       // defaults to /var/run/docker.sock
	Client     *http.Client // optional
}

type dockerStats struct {
	MemoryStats struct {
		Usage uint64 `json:"usage"`
		Stats struct {
			InactiveFile      uint64 `json:"inactive_file"`
			TotalInactiveFile uint64 `json:"total_inactive_file"`
			Cache             uint64 `json:"cache"`
		} `json:"stats"`
	} `json:"memory_stats"`
}

// Sample fetches one non-streaming stats payload from the Docker API.
func (d Docker) Sample(ctx context.Context) (uint64, error) {
	socketPath := d.SocketPath
	if socketPath == "" {
		socketPath = "/var/run/docker.sock"
	}

	client := d.Client
	if client == nil {
		transport := &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var dialer net.Dialer
				return dialer.DialContext(ctx, "unix", socketPath)
			},
		}
		client = &http.Client{Transport: transport}
		defer transport.CloseIdleConnections()
	}

	endpoint := "http://docker/containers/" + url.PathEscape(d.Container) + "/stats?stream=false&one-shot=true"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return 0, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, err
	}
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("docker stats for container %q: status %d: %s", d.Container, resp.StatusCode, bodySnippet(body))
	}

	var stats dockerStats
	if err := json.Unmarshal(body, &stats); err != nil {
		return 0, fmt.Errorf("decode docker stats: %w", err)
	}

	usage := stats.MemoryStats.Usage
	if v := stats.MemoryStats.Stats.InactiveFile; v > 0 && v < usage {
		return usage - v, nil
	}
	if v := stats.MemoryStats.Stats.TotalInactiveFile; v > 0 && v < usage {
		return usage - v, nil
	}
	return usage, nil
}

func bodySnippet(body []byte) string {
	const max = 200
	s := strings.TrimSpace(string(body))
	if len(s) > max {
		s = s[:max] + "..."
	}
	return s
}

// Proc samples the resident set size of a local Linux process.
type Proc struct {
	PID int
}

// Sample reads VmRSS from /proc/<pid>/status and converts kB to bytes.
func (p Proc) Sample(ctx context.Context) (uint64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", p.PID))
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "VmRSS:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return 0, fmt.Errorf("malformed VmRSS line in /proc/%d/status", p.PID)
		}
		kb, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			return 0, fmt.Errorf("parse VmRSS for pid %d: %w", p.PID, err)
		}
		return kb * 1024, nil
	}
	return 0, fmt.Errorf("VmRSS not found in /proc/%d/status", p.PID)
}

// Recorder periodically samples a Sampler and stores the readings.
type Recorder struct {
	mu      sync.Mutex
	samples []model.MemSample
	errs    int
	lastErr error

	stopOnce sync.Once
	stopCh   chan struct{}
	done     chan struct{}
}

// Start samples s immediately and then every interval until ctx is done or
// Stop is called. Sampling errors are recorded and do not stop the recorder.
func Start(ctx context.Context, s Sampler, interval time.Duration) *Recorder {
	if interval <= 0 {
		interval = time.Millisecond
	}
	r := &Recorder{
		stopCh: make(chan struct{}),
		done:   make(chan struct{}),
	}
	go r.run(ctx, s, interval)
	return r
}

func (r *Recorder) run(ctx context.Context, s Sampler, interval time.Duration) {
	defer close(r.done)
	r.sample(ctx, s)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-r.stopCh:
			return
		case <-ticker.C:
			r.sample(ctx, s)
		}
	}
}

func (r *Recorder) sample(ctx context.Context, s Sampler) {
	bytes, err := s.Sample(ctx)
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	if err != nil {
		r.errs++
		r.lastErr = err
		return
	}
	r.samples = append(r.samples, model.MemSample{At: now, Bytes: bytes})
}

// Stop terminates sampling, waits for the sampling goroutine to exit, and
// returns all collected samples in time order. Repeated calls return the same
// samples.
func (r *Recorder) Stop() []model.MemSample {
	r.stopOnce.Do(func() { close(r.stopCh) })
	<-r.done
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]model.MemSample, len(r.samples))
	copy(out, r.samples)
	return out
}

// Errors returns the number of failed samples.
func (r *Recorder) Errors() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.errs
}

// LastError returns the most recent sampling error, if any.
func (r *Recorder) LastError() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.lastErr
}
