package report

import (
	"bytes"
	_ "embed"
	"fmt"
	"html/template"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"apifuzz/internal/model"
)

//go:embed templates/report.html.tmpl
var reportTemplateText string

// HTML writes a self-contained HTML report to outDir/report.html.
type HTML struct{}

type statusRow struct {
	Code  int
	Count int
	Share float64
}

type reportView struct {
	*model.Report
	StartStr       string
	EndStr         string
	DurationStr    string
	Throughput     float64
	HasMemory      bool
	HistogramSVG   template.HTML
	MemorySVG      template.HTML
	StatusCodeRows []statusRow
	AnomalyCount   int
}

var (
	tmplOnce sync.Once
	tmpl     *template.Template
	tmplErr  error
)

func templateFuncs() template.FuncMap {
	return template.FuncMap{
		"ms": func(d time.Duration) string {
			return fmt.Sprintf("%.1f", float64(d)/float64(time.Millisecond))
		},
		"pct": func(f float64) string {
			return fmt.Sprintf("%.1f%%", f*100)
		},
		"sevClass": func(s model.Severity) string {
			switch s {
			case model.SevCritical:
				return "sev-critical"
			case model.SevHigh:
				return "sev-high"
			case model.SevMedium:
				return "sev-medium"
			case model.SevLow:
				return "sev-low"
			default:
				return "sev-low"
			}
		},
		// caseCount is the number of distinct cases merged into an anomaly.
		"caseCount": func(a model.Anomaly) int {
			if len(a.CaseIDs) > 0 {
				return len(a.CaseIDs)
			}
			if a.CaseID != "" {
				return 1
			}
			return 0
		},
		// moreCases is the number of merged cases beyond the first (reproduce) case.
		"moreCases": func(a model.Anomaly) int {
			if len(a.CaseIDs) > 1 {
				return len(a.CaseIDs) - 1
			}
			return 0
		},
	}
}

func parsedTemplate() (*template.Template, error) {
	tmplOnce.Do(func() {
		tmpl, tmplErr = template.New("report").Funcs(templateFuncs()).Parse(reportTemplateText)
	})
	return tmpl, tmplErr
}

func buildView(r *model.Report) *reportView {
	v := &reportView{
		Report:       r,
		StartStr:     formatTime(r.StartedAt),
		EndStr:       formatTime(r.FinishedAt),
		DurationStr:  formatDuration(r.FinishedAt.Sub(r.StartedAt)),
		Throughput:   r.Throughput,
		HasMemory:    len(r.Memory) > 0,
		HistogramSVG: histogramSVG(r.HistogramBounds, r.HistogramCounts),
		MemorySVG:    memorySVG(r.Memory),
		AnomalyCount: len(r.Anomalies),
	}
	codes := make([]int, 0, len(r.Overall.StatusCodes))
	for c := range r.Overall.StatusCodes {
		codes = append(codes, c)
	}
	sort.Ints(codes)
	for _, c := range codes {
		count := r.Overall.StatusCodes[c]
		share := 0.0
		if r.Overall.Requests > 0 {
			share = float64(count) / float64(r.Overall.Requests)
		}
		v.StatusCodeRows = append(v.StatusCodeRows, statusRow{Code: c, Count: count, Share: share})
	}
	return v
}

func formatTime(t time.Time) string {
	if t.IsZero() {
		return "—"
	}
	return t.Format("2006-01-02 15:04:05 MST")
}

// Write implements model.Reporter.
func (HTML) Write(r *model.Report, outDir string) (string, error) {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return "", err
	}
	t, err := parsedTemplate()
	if err != nil {
		return "", err
	}
	var buf bytes.Buffer
	if err := t.Execute(&buf, buildView(r)); err != nil {
		return "", err
	}
	path := filepath.Join(outDir, "report.html")
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		return "", err
	}
	return path, nil
}
