package tcpfuzz

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"apifuzz/internal/model"
)

func startEchoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer c.Close()
				header := make([]byte, 6)
				if _, err := io.ReadFull(c, header); err != nil {
					return
				}
				length := int(binary.BigEndian.Uint16(header[4:6]))
				payload := make([]byte, length)
				if _, err := io.ReadFull(c, payload); err != nil {
					return
				}
				resp := make([]byte, 6+length)
				copy(resp[:6], header)
				resp[3] = 0x82
				copy(resp[6:], payload)
				_, _ = c.Write(resp)
			}(conn)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})
	return ln.Addr().String()
}

func startSilentServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer c.Close()
				<-stop
			}(conn)
		}
	}()
	t.Cleanup(func() {
		close(stop)
		_ = ln.Close()
		wg.Wait()
	})
	return ln.Addr().String()
}

func startCloseImmediatelyServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer c.Close()
				// Consume the request so closing yields a clean EOF rather
				// than a reset from unread data, then close without replying.
				header := make([]byte, 6)
				if _, err := io.ReadFull(c, header); err != nil {
					return
				}
				length := int(binary.BigEndian.Uint16(header[4:6]))
				payload := make([]byte, length)
				if _, err := io.ReadFull(c, payload); err != nil {
					return
				}
			}(conn)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})
	return ln.Addr().String()
}

func testCases(t *testing.T, tmpl *Template) []model.FuzzCase {
	t.Helper()
	return []model.FuzzCase{{
		ID:          "TCP demo#valid#0",
		Endpoint:    "TCP demo",
		Category:    model.CatValid,
		Description: "valid template frame",
		Method:      "TCP",
		Body:        tmpl.Encode(nil),
	}}
}

func TestRunSuccess(t *testing.T) {
	tmpl := loadDemoTemplate(t)
	addr := startEchoServer(t)
	cases := testCases(t, tmpl)

	var callbackCount int
	cfg := model.RunConfig{Concurrency: 2, Timeout: time.Second}
	results := Run(context.Background(), addr, cases, cfg, tmpl.Response, func(model.Result) {
		callbackCount++
	})

	if len(results) != 1 {
		t.Fatalf("results = %d, want 1", len(results))
	}
	if callbackCount != 1 {
		t.Fatalf("onResult calls = %d, want 1", callbackCount)
	}
	r := results[0]
	if r.ErrorKind != model.ErrNone {
		t.Fatalf("ErrorKind = %q (%s), want none", r.ErrorKind, r.Error)
	}
	if r.StatusCode != 0 {
		t.Fatalf("StatusCode = %d, want 0", r.StatusCode)
	}
	if r.BytesIn != int64(6+len("hello")) {
		t.Fatalf("BytesIn = %d, want %d", r.BytesIn, 6+len("hello"))
	}
	if r.CaseID != cases[0].ID || r.Endpoint != cases[0].Endpoint || r.Category != cases[0].Category {
		t.Fatalf("result metadata = %+v, want case metadata from %+v", r, cases[0])
	}
	if r.Latency <= 0 {
		t.Fatalf("Latency = %v, want positive", r.Latency)
	}
	if r.StartedAt.IsZero() {
		t.Fatal("StartedAt is zero")
	}
}

func TestRunTimeout(t *testing.T) {
	tmpl := loadDemoTemplate(t)
	addr := startSilentServer(t)
	cfg := model.RunConfig{Concurrency: 1, Timeout: 100 * time.Millisecond}
	results := Run(context.Background(), addr, testCases(t, tmpl), cfg, tmpl.Response, nil)
	if len(results) != 1 {
		t.Fatalf("results = %d, want 1", len(results))
	}
	if results[0].ErrorKind != model.ErrTimeout {
		t.Fatalf("ErrorKind = %q (%s), want %q", results[0].ErrorKind, results[0].Error, model.ErrTimeout)
	}
}

func TestRunEOF(t *testing.T) {
	tmpl := loadDemoTemplate(t)
	addr := startCloseImmediatelyServer(t)
	cfg := model.RunConfig{Concurrency: 1, Timeout: time.Second}
	results := Run(context.Background(), addr, testCases(t, tmpl), cfg, tmpl.Response, nil)
	if len(results) != 1 {
		t.Fatalf("results = %d, want 1", len(results))
	}
	if results[0].ErrorKind != model.ErrEOF {
		t.Fatalf("ErrorKind = %q (%s), want %q", results[0].ErrorKind, results[0].Error, model.ErrEOF)
	}
}

func TestRunRefused(t *testing.T) {
	tmpl := loadDemoTemplate(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatalf("close listener: %v", err)
	}

	cfg := model.RunConfig{Concurrency: 1, Timeout: time.Second}
	results := Run(context.Background(), addr, testCases(t, tmpl), cfg, tmpl.Response, nil)
	if len(results) != 1 {
		t.Fatalf("results = %d, want 1", len(results))
	}
	if results[0].ErrorKind != model.ErrRefused {
		t.Fatalf("ErrorKind = %q (%s), want %q", results[0].ErrorKind, results[0].Error, model.ErrRefused)
	}
}

func TestRunDurationRepeatsCases(t *testing.T) {
	tmpl := loadDemoTemplate(t)
	addr := startEchoServer(t)
	cases := testCases(t, tmpl)

	cfg := model.RunConfig{Concurrency: 2, Timeout: time.Second, Duration: 150 * time.Millisecond}
	results := Run(context.Background(), addr, cases, cfg, tmpl.Response, nil)
	if len(results) < 2 {
		t.Fatalf("duration run produced %d results, want repeated cases", len(results))
	}
	for _, r := range results {
		if r.CaseID != cases[0].ID {
			t.Fatalf("unexpected case ID %q", r.CaseID)
		}
		if r.ErrorKind != model.ErrNone {
			t.Fatalf("result error = %q (%s), want none", r.ErrorKind, r.Error)
		}
	}
}
