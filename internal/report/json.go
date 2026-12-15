// Package report renders model.Report values as JSON and a self-contained
// HTML document suitable for offline viewing.
package report

import (
	"encoding/json"
	"os"
	"path/filepath"

	"apifuzz/internal/model"
)

// JSON writes r as indented JSON to outDir/report.json.
type JSON struct{}

// Write implements model.Reporter.
func (JSON) Write(r *model.Report, outDir string) (string, error) {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return "", err
	}
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return "", err
	}
	data = append(data, '\n')
	path := filepath.Join(outDir, "report.json")
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return "", err
	}
	return path, nil
}

// WriteAll writes the JSON report followed by the HTML report and returns the
// paths of the files in the order they were written.
func WriteAll(r *model.Report, outDir string) ([]string, error) {
	jsonPath, err := (JSON{}).Write(r, outDir)
	if err != nil {
		return nil, err
	}
	htmlPath, err := (HTML{}).Write(r, outDir)
	if err != nil {
		return []string{jsonPath}, err
	}
	return []string{jsonPath, htmlPath}, nil
}
