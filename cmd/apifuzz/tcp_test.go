package main

import (
	"fmt"
	"testing"
	"time"

	"apifuzz/internal/model"
)

func TestValidateTCPRunOptions(t *testing.T) {
	valid := tcpRunOptions{
		templatePath: "target/protocol.json",
		target:       "127.0.0.1:9090",
		concurrency:  20,
		rate:         0,
		timeout:      time.Second,
		duration:     0,
	}
	tests := []struct {
		name    string
		modify  func(*tcpRunOptions)
		wantErr bool
	}{
		{name: "valid", modify: func(*tcpRunOptions) {}},
		{name: "missing template", modify: func(o *tcpRunOptions) { o.templatePath = "" }, wantErr: true},
		{name: "missing target", modify: func(o *tcpRunOptions) { o.target = "" }, wantErr: true},
		{name: "zero concurrency", modify: func(o *tcpRunOptions) { o.concurrency = 0 }, wantErr: true},
		{name: "negative rate", modify: func(o *tcpRunOptions) { o.rate = -1 }, wantErr: true},
		{name: "zero timeout", modify: func(o *tcpRunOptions) { o.timeout = 0 }, wantErr: true},
		{name: "negative duration", modify: func(o *tcpRunOptions) { o.duration = -time.Second }, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o := valid
			tt.modify(&o)
			err := validateTCPRunOptions(o)
			if tt.wantErr && err == nil {
				t.Fatalf("validateTCPRunOptions() = nil, want error")
			}
			if !tt.wantErr && err != nil {
				t.Fatalf("validateTCPRunOptions(): unexpected error: %v", err)
			}
		})
	}
}

func TestValidateTCPReplayOptions(t *testing.T) {
	valid := tcpReplayOptions{
		templatePath: "target/protocol.json",
		target:       "127.0.0.1:9090",
		caseID:       "TCP demo#valid#0",
		timeout:      2 * time.Second,
	}
	tests := []struct {
		name    string
		modify  func(*tcpReplayOptions)
		wantErr bool
	}{
		{name: "valid", modify: func(*tcpReplayOptions) {}},
		{name: "missing template", modify: func(o *tcpReplayOptions) { o.templatePath = "" }, wantErr: true},
		{name: "missing target", modify: func(o *tcpReplayOptions) { o.target = "" }, wantErr: true},
		{name: "missing case", modify: func(o *tcpReplayOptions) { o.caseID = "" }, wantErr: true},
		{name: "zero timeout", modify: func(o *tcpReplayOptions) { o.timeout = 0 }, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o := valid
			tt.modify(&o)
			err := validateTCPReplayOptions(o)
			if tt.wantErr && err == nil {
				t.Fatalf("validateTCPReplayOptions() = nil, want error")
			}
			if !tt.wantErr && err != nil {
				t.Fatalf("validateTCPReplayOptions(): unexpected error: %v", err)
			}
		})
	}
}

func TestTCPReproduceCommand(t *testing.T) {
	const caseID = "TCP demo#malformed#12"
	want := fmt.Sprintf("apifuzz tcp replay --template target/protocol.json --target 127.0.0.1:9090 --seed 42 --case '%s'", caseID)
	if got := tcpReproduceCommand("target/protocol.json", "127.0.0.1:9090", 42, caseID); got != want {
		t.Fatalf("tcpReproduceCommand() = %q, want %q", got, want)
	}
}

func TestRewriteTCPReproduce(t *testing.T) {
	rep := &model.Report{
		Anomalies: []model.Anomaly{
			{Kind: model.AnTransport, CaseID: "TCP demo#malformed#3", Reproduce: "apifuzz replay --spec x"},
			{Kind: model.AnTimeout, CaseID: "TCP demo#malformed#4", Reproduce: "apifuzz replay --spec x"},
		},
	}
	rewriteTCPReproduce(rep, "target/protocol.json", "127.0.0.1:9090", 42)
	for i, a := range rep.Anomalies {
		want := tcpReproduceCommand("target/protocol.json", "127.0.0.1:9090", 42, a.CaseID)
		if a.Reproduce != want {
			t.Errorf("anomaly %d reproduce = %q, want %q", i, a.Reproduce, want)
		}
	}
	// nil report must not panic.
	rewriteTCPReproduce(nil, "t", "a", 1)
}
