package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"apifuzz/internal/model"
)

func repoFile(parts ...string) string {
	return filepath.Join(append([]string{"..", ".."}, parts...)...)
}

func executeCLI(t *testing.T, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	cmd := newRootCmd()
	var out, errOut bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&errOut)
	cmd.SetArgs(args)
	err = cmd.Execute()
	return out.String(), errOut.String(), err
}

func TestListCommand(t *testing.T) {
	spec := repoFile("target", "openapi.yaml")
	stdout, stderr, err := executeCLI(t, "list", "--spec", spec, "--seed", "42")
	if err != nil {
		t.Fatalf("list: %v (stderr: %s)", err, stderr)
	}
	for _, want := range []string{"CASE ID", "GET /health#valid#0", "POST /users#valid#0"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("list output missing %q:\n%s", want, stdout)
		}
	}

	// Category filter keeps only matching cases.
	stdout, _, err = executeCLI(t, "list", "--spec", spec, "--seed", "42", "--category", "boundary")
	if err != nil {
		t.Fatalf("list --category boundary: %v", err)
	}
	if !strings.Contains(stdout, "#boundary#") {
		t.Errorf("filtered list missing boundary cases:\n%s", stdout)
	}
	if strings.Contains(stdout, "#valid#") {
		t.Errorf("filtered list unexpectedly contains valid cases:\n%s", stdout)
	}

	if _, _, err := executeCLI(t, "list", "--spec", spec, "--category", "bogus"); err == nil {
		t.Error("list with bogus category: want error")
	}
	if _, _, err := executeCLI(t, "list"); err == nil {
		t.Error("list without --spec: want error")
	}
	if _, _, err := executeCLI(t, "list", "--spec", repoFile("target", "missing.yaml")); err == nil {
		t.Error("list with missing spec file: want error")
	}
}

func TestVersionCommand(t *testing.T) {
	stdout, _, err := executeCLI(t, "version")
	if err != nil {
		t.Fatalf("version: %v", err)
	}
	if !strings.Contains(stdout, "apifuzz version "+version) {
		t.Errorf("version output = %q, want apifuzz version %s", stdout, version)
	}
}

func newBuggyHTTPTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if r.Method == http.MethodPost && r.URL.Path == "/users" {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"status":"ok"}`)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func readReport(t *testing.T, outDir string) model.Report {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(outDir, "report.json"))
	if err != nil {
		t.Fatalf("read report.json: %v", err)
	}
	var rep model.Report
	if err := json.Unmarshal(data, &rep); err != nil {
		t.Fatalf("parse report.json: %v", err)
	}
	return rep
}

func TestRunCommandEndToEnd(t *testing.T) {
	spec := repoFile("target", "openapi.yaml")
	srv := newBuggyHTTPTestServer(t)
	outDir := filepath.Join(t.TempDir(), "out")

	stdout, stderr, err := executeCLI(t, "run",
		"--spec", spec,
		"--target", srv.URL,
		"--duration", "0",
		"--quiet",
		"--seed", "42",
		"--timeout", "2s",
		"--out", outDir,
	)
	if err != nil {
		t.Fatalf("run: %v (stderr: %s)", err, stderr)
	}
	if !strings.Contains(stdout, "run summary") || !strings.Contains(stdout, "anomalies:") {
		t.Errorf("run stdout missing summary:\n%s", stdout)
	}
	jsonPath := filepath.Join(outDir, "report.json")
	htmlPath := filepath.Join(outDir, "report.html")
	if info, err := os.Stat(jsonPath); err != nil || info.Size() == 0 {
		t.Fatalf("report.json missing or empty: %v", err)
	}
	html, err := os.ReadFile(htmlPath)
	if err != nil || len(html) == 0 {
		t.Fatalf("report.html missing or empty: %v", err)
	}

	rep := readReport(t, outDir)
	if rep.Overall.Requests == 0 {
		t.Fatal("report has no requests")
	}
	foundServerError := false
	for _, a := range rep.Anomalies {
		if a.Kind == model.AnServerError && a.Endpoint == "POST /users" {
			foundServerError = true
		}
	}
	if !foundServerError {
		t.Fatalf("expected server_error anomaly for POST /users, got %+v", rep.Anomalies)
	}
}

func TestRunFailOnHighExitCode(t *testing.T) {
	spec := repoFile("target", "openapi.yaml")
	srv := newBuggyHTTPTestServer(t)
	outDir := filepath.Join(t.TempDir(), "failout")

	_, _, err := executeCLI(t, "run",
		"--spec", spec,
		"--target", srv.URL,
		"--duration", "0",
		"--quiet",
		"--seed", "0", // exercises the clock-derived seed path
		"--categories", "valid",
		"--fail-on", "high",
		"--timeout", "2s",
		"--out", outDir,
	)
	if err == nil {
		t.Fatal("run --fail-on high: want exit error")
	}
	var ee *exitError
	if !errors.As(err, &ee) {
		t.Fatalf("run --fail-on high error = %T %v, want *exitError", err, err)
	}
	if ee.code != 2 {
		t.Fatalf("exit code = %d, want 2", ee.code)
	}
}

func TestFailOnErrorMapping(t *testing.T) {
	anomalies := []model.Anomaly{
		{Severity: model.SevMedium},
		{Severity: model.SevHigh},
		{Severity: model.SevCritical},
	}
	tests := []struct {
		name      string
		threshold model.Severity
		enabled   bool
		wantCode  int
	}{
		{name: "disabled", threshold: model.SevLow, enabled: false, wantCode: 0},
		{name: "below threshold", threshold: model.SevCritical, enabled: true, wantCode: 2},
		{name: "high enabled", threshold: model.SevHigh, enabled: true, wantCode: 2},
		{name: "no findings", threshold: model.SevLow, enabled: true, wantCode: 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			findings := anomalies
			if tt.name == "no findings" {
				findings = nil
			}
			err := failOnError(findings, tt.threshold, tt.enabled)
			if tt.wantCode == 0 {
				if err != nil {
					t.Fatalf("failOnError() = %v, want nil", err)
				}
				return
			}
			var ee *exitError
			if !errors.As(err, &ee) {
				t.Fatalf("failOnError() = %T %v, want *exitError", err, err)
			}
			if ee.code != tt.wantCode {
				t.Fatalf("exit code = %d, want %d", ee.code, tt.wantCode)
			}
			if ee.Error() == "" || ee.Unwrap() == nil {
				t.Errorf("exitError Error()/Unwrap() unexpectedly empty: %v", ee)
			}
		})
	}
}

func TestRunInvalidFlags(t *testing.T) {
	spec := repoFile("target", "openapi.yaml")
	if _, _, err := executeCLI(t, "run", "--target", "http://127.0.0.1:1"); err == nil {
		t.Error("run without --spec: want error")
	}
	if _, _, err := executeCLI(t, "run", "--spec", spec, "--fail-on", "bogus"); err == nil {
		t.Error("run --fail-on bogus: want error")
	}
	if _, _, err := executeCLI(t, "run", "--spec", spec, "--endpoint", "missing-endpoint"); err == nil {
		t.Error("run with unmatched --endpoint: want error")
	}
}

func TestValidateRunOptions(t *testing.T) {
	valid := runOptions{
		specPath:    "spec.yaml",
		concurrency: 1,
		timeout:     time.Second,
		memInterval: time.Second,
		latencyK:    3,
	}
	tests := []struct {
		name    string
		modify  func(*runOptions)
		wantErr bool
	}{
		{name: "valid", modify: func(*runOptions) {}},
		{name: "missing spec", modify: func(o *runOptions) { o.specPath = "" }, wantErr: true},
		{name: "zero concurrency", modify: func(o *runOptions) { o.concurrency = 0 }, wantErr: true},
		{name: "negative rate", modify: func(o *runOptions) { o.rate = -1 }, wantErr: true},
		{name: "zero timeout", modify: func(o *runOptions) { o.timeout = 0 }, wantErr: true},
		{name: "negative duration", modify: func(o *runOptions) { o.duration = -time.Second }, wantErr: true},
		{name: "zero mem interval", modify: func(o *runOptions) { o.memInterval = 0 }, wantErr: true},
		{name: "zero latency k", modify: func(o *runOptions) { o.latencyK = 0 }, wantErr: true},
		{name: "negative watch pid", modify: func(o *runOptions) { o.watchPID = -1 }, wantErr: true},
		{name: "watch container and pid", modify: func(o *runOptions) { o.watchContainer = "c"; o.watchPID = 1 }, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o := valid
			tt.modify(&o)
			err := validateRunOptions(o)
			if tt.wantErr && err == nil {
				t.Fatalf("validateRunOptions() = nil, want error")
			}
			if !tt.wantErr && err != nil {
				t.Fatalf("validateRunOptions(): unexpected error: %v", err)
			}
		})
	}
}

func TestReplayCommand(t *testing.T) {
	spec := repoFile("target", "openapi.yaml")
	srv := newBuggyHTTPTestServer(t)

	stdout, stderr, err := executeCLI(t, "replay",
		"--spec", spec,
		"--target", srv.URL,
		"--seed", "0",
		"--case", "POST /users#valid#0",
		"--verbose",
	)
	if err != nil {
		t.Fatalf("replay: %v (stderr: %s)", err, stderr)
	}
	for _, want := range []string{"request:", "method:  POST", "status:  500 Internal Server Error", "body:"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("replay output missing %q:\n%s", want, stdout)
		}
	}

	// Unknown case on a known endpoint includes close-ID hints.
	_, _, err = executeCLI(t, "replay", "--spec", spec, "--target", srv.URL, "--seed", "0", "--case", "POST /users#nope#99")
	if err == nil || !strings.Contains(err.Error(), "not found") {
		t.Errorf("replay unknown case error = %v, want not found", err)
	}
	// Unknown endpoint gets the list hint without close IDs.
	_, _, err = executeCLI(t, "replay", "--spec", spec, "--target", srv.URL, "--seed", "0", "--case", "DELETE /missing#valid#0")
	if err == nil || !strings.Contains(err.Error(), "apifuzz list") {
		t.Errorf("replay unknown endpoint error = %v, want list hint", err)
	}
	if _, _, err := executeCLI(t, "replay"); err == nil {
		t.Error("replay without required flags: want error")
	}
}

// startTestTCPServer starts a small TCP listener that echoes a valid response
// frame for each request frame it can read.
func startTestTCPServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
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
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))
				for {
					header := make([]byte, 6)
					if _, err := io.ReadFull(c, header); err != nil {
						return
					}
					length := int(binary.BigEndian.Uint16(header[4:6]))
					payload := make([]byte, length)
					if _, err := io.ReadFull(c, payload); err != nil {
						return
					}
					resp := make([]byte, 6+len(payload))
					copy(resp[:6], header)
					resp[3] = 0x82
					copy(resp[6:], payload)
					if _, err := c.Write(resp); err != nil {
						return
					}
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

func TestTCPListCommand(t *testing.T) {
	tmpl := repoFile("target", "protocol.json")
	stdout, stderr, err := executeCLI(t, "tcp", "list", "--template", tmpl, "--seed", "42")
	if err != nil {
		t.Fatalf("tcp list: %v (stderr: %s)", err, stderr)
	}
	for _, want := range []string{"CASE ID", "TCP demo#valid#0", "type = 3 with empty payload"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("tcp list output missing %q:\n%s", want, stdout)
		}
	}
	if _, _, err := executeCLI(t, "tcp", "list"); err == nil {
		t.Error("tcp list without --template: want error")
	}
	if _, _, err := executeCLI(t, "tcp", "list", "--template", tmpl, "--category", "bogus"); err == nil {
		t.Error("tcp list --category bogus: want error")
	}
}

func TestTCPRunCommandEndToEnd(t *testing.T) {
	tmpl := repoFile("target", "protocol.json")
	addr := startTestTCPServer(t)
	outDir := filepath.Join(t.TempDir(), "tcpout")

	stdout, stderr, err := executeCLI(t, "tcp", "run",
		"--template", tmpl,
		"--target", addr,
		"--seed", "42",
		"--duration", "0",
		"--quiet",
		"--concurrency", "10",
		"--timeout", "100ms",
		"--out", outDir,
	)
	if err != nil {
		t.Fatalf("tcp run: %v (stderr: %s)", err, stderr)
	}
	if !strings.Contains(stdout, "run summary") || !strings.Contains(stdout, "TCP demo") {
		t.Errorf("tcp run stdout missing summary:\n%s", stdout)
	}
	if _, err := os.Stat(filepath.Join(outDir, "report.json")); err != nil {
		t.Fatalf("tcp report.json missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(outDir, "report.html")); err != nil {
		t.Fatalf("tcp report.html missing: %v", err)
	}
	rep := readReport(t, outDir)
	if rep.Overall.Requests == 0 {
		t.Fatal("tcp report has no requests")
	}
	if rep.Target != "tcp://"+addr {
		t.Errorf("tcp report target = %q, want tcp://%s", rep.Target, addr)
	}
}

func TestTCPReplayCommand(t *testing.T) {
	tmpl := repoFile("target", "protocol.json")
	addr := startTestTCPServer(t)

	stdout, stderr, err := executeCLI(t, "tcp", "replay",
		"--template", tmpl,
		"--target", addr,
		"--seed", "42",
		"--case", "TCP demo#valid#0",
		"--verbose",
	)
	if err != nil {
		t.Fatalf("tcp replay: %v (stderr: %s)", err, stderr)
	}
	for _, want := range []string{"case:", "category:", "description:", "sent:", "response:", "error:     none"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("tcp replay output missing %q:\n%s", want, stdout)
		}
	}

	_, _, err = executeCLI(t, "tcp", "replay", "--template", tmpl, "--target", addr, "--seed", "42", "--case", "TCP demo#nope#99")
	if err == nil || !strings.Contains(err.Error(), "not found") {
		t.Errorf("tcp replay unknown case error = %v, want not found", err)
	}
	_, _, err = executeCLI(t, "tcp", "replay", "--template", tmpl, "--target", addr, "--seed", "42", "--case", "nope")
	if err == nil || !strings.Contains(err.Error(), "apifuzz tcp list") {
		t.Errorf("tcp replay unknown endpoint error = %v, want tcp list hint", err)
	}
	if _, _, err := executeCLI(t, "tcp", "replay"); err == nil {
		t.Error("tcp replay without required flags: want error")
	}
}

func TestTCPInvalidFlags(t *testing.T) {
	tmpl := repoFile("target", "protocol.json")
	if _, _, err := executeCLI(t, "tcp", "run"); err == nil {
		t.Error("tcp run without --template: want error")
	}
	if _, _, err := executeCLI(t, "tcp", "run", "--template", tmpl, "--fail-on", "bogus"); err == nil {
		t.Error("tcp run --fail-on bogus: want error")
	}
}

func TestPrintHexDumpAndSnippetBytes(t *testing.T) {
	var buf bytes.Buffer
	printHexDump(&buf, nil, 16)
	if !strings.Contains(buf.String(), "(empty)") {
		t.Errorf("empty hex dump = %q", buf.String())
	}
	buf.Reset()
	printHexDump(&buf, []byte("abcdef"), 4)
	if !strings.Contains(buf.String(), "2 more bytes") {
		t.Errorf("truncated hex dump = %q", buf.String())
	}
	if got := snippetBytes(nil, 10); got != "(empty)" {
		t.Errorf("snippetBytes(nil) = %q", got)
	}
	if got := snippetBytes([]byte("abcdefghij"), 4); !strings.Contains(got, "truncated") {
		t.Errorf("snippetBytes truncated = %q", got)
	}
}
