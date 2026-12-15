package main

import (
	"fmt"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"apifuzz/internal/model"
)

const (
	// terminalProgressInterval is the refresh cadence on an interactive stderr.
	terminalProgressInterval = 250 * time.Millisecond
	// plainProgressInterval is the cadence when stderr is redirected to a file
	// or pipe, where carriage-return updates would be unreadable.
	plainProgressInterval = 5 * time.Second
)

// progress tracks run counters and renders a live progress line on stderr.
// Counters are atomic so the runner callback can update them from its
// collector goroutine while the ticker goroutine reads them.
type progress struct {
	w         io.Writer
	enabled   bool
	terminal  bool
	interval  time.Duration
	startedAt time.Time

	sent      atomic.Int64
	server5xx atomic.Int64
	timeouts  atomic.Int64
	errs      atomic.Int64

	stopCh   chan struct{}
	doneCh   chan struct{}
	stopOnce sync.Once
}

// newProgress builds a progress reporter writing to w. quiet disables all
// output; otherwise a character device gets 250ms in-place updates and any
// other writer gets a plain line every 5s.
func newProgress(w io.Writer, quiet bool) *progress {
	p := &progress{
		w:         w,
		startedAt: time.Now(),
		stopCh:    make(chan struct{}),
		doneCh:    make(chan struct{}),
	}
	if quiet {
		return p
	}
	p.enabled = true
	if f, ok := w.(*os.File); ok {
		if info, err := f.Stat(); err == nil && info.Mode()&os.ModeCharDevice != 0 {
			p.terminal = true
		}
	}
	p.interval = plainProgressInterval
	if p.terminal {
		p.interval = terminalProgressInterval
	}
	return p
}

// onResult is the runner callback: it only bumps atomic counters so it never
// slows down or blocks the collector.
func (p *progress) onResult(r model.Result) {
	p.sent.Add(1)
	if r.StatusCode >= 500 && r.StatusCode <= 599 {
		p.server5xx.Add(1)
	}
	if r.ErrorKind != model.ErrNone {
		p.errs.Add(1)
	}
	if r.ErrorKind == model.ErrTimeout {
		p.timeouts.Add(1)
	}
}

// start launches the ticker goroutine. It is a no-op when progress is
// disabled but still closes doneCh so stop never blocks.
func (p *progress) start() {
	if !p.enabled {
		close(p.doneCh)
		return
	}
	go func() {
		defer close(p.doneCh)
		ticker := time.NewTicker(p.interval)
		defer ticker.Stop()

		lastSent := int64(0)
		lastAt := p.startedAt
		for {
			select {
			case <-p.stopCh:
				return
			case now := <-ticker.C:
				sent := p.sent.Load()
				rps := 0.0
				if seconds := now.Sub(lastAt).Seconds(); seconds > 0 {
					rps = float64(sent-lastSent) / seconds
				}
				p.print(now.Sub(p.startedAt), sent, rps, true)
				lastSent, lastAt = sent, now
			}
		}
	}()
}

// stop halts the ticker, waits for the goroutine, and leaves one final
// progress line on stderr.
func (p *progress) stop() {
	if !p.enabled {
		return
	}
	p.stopOnce.Do(func() { close(p.stopCh) })
	<-p.doneCh

	elapsed := time.Since(p.startedAt)
	sent := p.sent.Load()
	rps := 0.0
	if seconds := elapsed.Seconds(); seconds > 0 {
		rps = float64(sent) / seconds
	}
	if p.terminal {
		fmt.Fprint(p.w, "\r\033[2K")
	}
	p.print(elapsed, sent, rps, false)
}

// print renders one progress line. In-place terminal updates overwrite the
// current line; plain updates end with a newline.
func (p *progress) print(elapsed time.Duration, sent int64, rps float64, inPlace bool) {
	line := fmt.Sprintf("sent=%d req/s=%.1f 5xx=%d timeouts=%d errors=%d elapsed=%s",
		sent, rps, p.server5xx.Load(), p.timeouts.Load(), p.errs.Load(), formatDur(elapsed))
	if p.terminal && inPlace {
		fmt.Fprintf(p.w, "\r\033[2K%s", line)
		return
	}
	fmt.Fprintln(p.w, line)
}
