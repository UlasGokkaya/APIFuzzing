package tcpfuzz

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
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

	// maxResponsePayload guards against absurd lengths in hostile responses.
	maxResponsePayload = 64 << 20 // 64 MiB
)

// Classify maps a transport-level error to a model.ErrorKind, mirroring
// runner.Classify for the HTTP runner.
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

// Run sends every case concurrently over TCP against addr. With Duration == 0
// each case is sent once; with Duration > 0 cases are cycled round-robin until
// the duration elapses or ctx is cancelled. In-flight requests are allowed to
// finish under their own per-request timeout.
//
// onResult, when non-nil, is invoked once per result from the single collector
// goroutine.
func Run(ctx context.Context, addr string, cases []model.FuzzCase, cfg model.RunConfig, resp ResponseSpec, onResult func(model.Result)) []model.Result {
	if len(cases) == 0 {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	conc := cfg.Concurrency
	if conc <= 0 {
		conc = defaultConcurrency
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}

	var limiter *rate.Limiter
	if cfg.Rate > 0 {
		limiter = rate.NewLimiter(rate.Limit(cfg.Rate), 1)
	}

	jobs := make(chan model.FuzzCase)
	results := make(chan model.Result)

	// Collector: the only goroutine that appends to the slice.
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
				results <- execute(ctx, addr, timeout, resp, c)
			}
		}()
	}

	produceCtx := ctx
	if cfg.Duration > 0 {
		var cancel context.CancelFunc
		produceCtx, cancel = context.WithTimeout(ctx, cfg.Duration)
		defer cancel()
	}

	go func() {
		defer close(jobs)
		for i := 0; ; i++ {
			if cfg.Duration == 0 && i >= len(cases) {
				return
			}
			c := cases[i%len(cases)]

			if limiter != nil {
				if err := limiter.Wait(produceCtx); err != nil {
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

func execute(parent context.Context, addr string, timeout time.Duration, resp ResponseSpec, c model.FuzzCase) model.Result {
	res := model.Result{
		CaseID:    c.ID,
		Endpoint:  c.Endpoint,
		Category:  c.Category,
		StartedAt: time.Now(),
	}

	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()

	response, latency, kind, err := sendFrame(ctx, addr, c.Body, timeout, resp)
	res.Latency = latency
	res.BytesIn = int64(len(response))
	if kind != model.ErrNone {
		res.ErrorKind = kind
		if err != nil {
			res.Error = err.Error()
		}
		return res
	}
	return res
}

// Send exchanges one raw frame with addr and returns the response bytes (or
// the partial bytes read before an error), the latency from dial to response
// read, and the classified transport error.
func Send(ctx context.Context, addr string, frame []byte, timeout time.Duration, resp ResponseSpec) (response []byte, latency time.Duration, kind model.ErrorKind, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	return sendFrame(ctx, addr, frame, timeout, resp)
}

func sendFrame(ctx context.Context, addr string, frame []byte, timeout time.Duration, resp ResponseSpec) ([]byte, time.Duration, model.ErrorKind, error) {
	started := time.Now()

	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, time.Since(started), Classify(err, ctx), err
	}
	defer conn.Close()

	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return nil, time.Since(started), Classify(err, ctx), err
	}
	if err := writeAll(conn, frame); err != nil {
		return nil, time.Since(started), Classify(err, ctx), err
	}

	raw, err := readResponse(conn, resp)
	latency := time.Since(started)
	if err != nil {
		return raw, latency, Classify(err, ctx), err
	}
	return raw, latency, model.ErrNone, nil
}

func writeAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}

func readResponse(r io.Reader, spec ResponseSpec) ([]byte, error) {
	if spec.HeaderSize <= 0 {
		return nil, fmt.Errorf("invalid response headerSize %d", spec.HeaderSize)
	}
	width, ok := kindWidth(spec.LengthKind)
	if !ok {
		return nil, fmt.Errorf("invalid response lengthKind %q", spec.LengthKind)
	}
	if spec.LengthOffset < 0 || spec.LengthOffset+width > spec.HeaderSize {
		return nil, fmt.Errorf("response length field out of header bounds")
	}

	header := make([]byte, spec.HeaderSize)
	n, err := io.ReadFull(r, header)
	if err != nil {
		return header[:n], err
	}

	var length uint64
	switch spec.LengthKind {
	case KindUint8:
		length = uint64(header[spec.LengthOffset])
	case KindUint16BE:
		length = uint64(binary.BigEndian.Uint16(header[spec.LengthOffset:]))
	case KindUint32BE:
		length = uint64(binary.BigEndian.Uint32(header[spec.LengthOffset:]))
	}
	if length > maxResponsePayload {
		return header, fmt.Errorf("response payload length %d exceeds limit %d", length, maxResponsePayload)
	}

	payload := make([]byte, int(length))
	m, err := io.ReadFull(r, payload)
	out := make([]byte, 0, len(header)+m)
	out = append(out, header...)
	out = append(out, payload[:m]...)
	if err != nil {
		return out, err
	}
	return out, nil
}
