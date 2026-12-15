package main

import (
	"reflect"
	"strings"
	"testing"

	"apifuzz/internal/model"
)

func TestParseCategories(t *testing.T) {
	all := map[model.Category]bool{
		model.CatValid:     true,
		model.CatBoundary:  true,
		model.CatType:      true,
		model.CatMalformed: true,
		model.CatOverflow:  true,
	}
	tests := []struct {
		name    string
		input   string
		want    map[model.Category]bool
		wantErr bool
	}{
		{name: "single", input: "valid", want: map[model.Category]bool{model.CatValid: true}},
		{
			name:  "several with whitespace",
			input: " valid, boundary ,type ",
			want: map[model.Category]bool{
				model.CatValid:    true,
				model.CatBoundary: true,
				model.CatType:     true,
			},
		},
		{name: "all", input: "all", want: all},
		{name: "all with others", input: "valid,ALL", want: all},
		{name: "empty", input: "", wantErr: true},
		{name: "only commas", input: " , ,", wantErr: true},
		{name: "unknown", input: "valid,bogus", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseCategories(tt.input)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("parseCategories(%q) = %v, want error", tt.input, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseCategories(%q): unexpected error: %v", tt.input, err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("parseCategories(%q) = %v, want %v", tt.input, got, tt.want)
			}
		})
	}
}

func TestFilterEndpoints(t *testing.T) {
	eps := []model.Endpoint{
		{Method: "GET", Path: "/health"},
		{Method: "POST", Path: "/users"},
		{Method: "GET", Path: "/items/{id}"},
	}
	tests := []struct {
		name   string
		filter string
		want   []string
	}{
		{name: "no filter", filter: "", want: []string{"GET /health", "POST /users", "GET /items/{id}"}},
		{name: "method substring", filter: "POST", want: []string{"POST /users"}},
		{name: "path substring", filter: "items", want: []string{"GET /items/{id}"}},
		{name: "no match", filter: "missing", want: []string{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := filterEndpoints(eps, tt.filter)
			keys := make([]string, len(got))
			for i, ep := range got {
				keys[i] = ep.Key()
			}
			if !reflect.DeepEqual(keys, tt.want) {
				t.Errorf("filterEndpoints(%q) keys = %v, want %v", tt.filter, keys, tt.want)
			}
		})
	}
}

func TestFilterCases(t *testing.T) {
	cases := []model.FuzzCase{
		{ID: "GET /a#valid#0", Endpoint: "GET /a", Category: model.CatValid},
		{ID: "GET /a#type#0", Endpoint: "GET /a", Category: model.CatType},
		{ID: "POST /b#type#0", Endpoint: "POST /b", Category: model.CatType},
	}
	typeOnly := map[model.Category]bool{model.CatType: true}
	all := map[model.Category]bool{model.CatValid: true, model.CatType: true}
	tests := []struct {
		name    string
		cats    map[model.Category]bool
		filter  string
		wantIDs []string
	}{
		{name: "all categories", cats: all, wantIDs: []string{"GET /a#valid#0", "GET /a#type#0", "POST /b#type#0"}},
		{name: "type only", cats: typeOnly, wantIDs: []string{"GET /a#type#0", "POST /b#type#0"}},
		{name: "category and endpoint", cats: typeOnly, filter: "POST", wantIDs: []string{"POST /b#type#0"}},
		{name: "endpoint only", cats: all, filter: "GET /a", wantIDs: []string{"GET /a#valid#0", "GET /a#type#0"}},
		{name: "empty category set", cats: map[model.Category]bool{}, wantIDs: []string{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := filterCases(cases, tt.cats, tt.filter)
			ids := make([]string, len(got))
			for i, c := range got {
				ids[i] = c.ID
			}
			if !reflect.DeepEqual(ids, tt.wantIDs) {
				t.Errorf("filterCases() IDs = %v, want %v", ids, tt.wantIDs)
			}
		})
	}
}

func TestSeverityAtLeast(t *testing.T) {
	tests := []struct {
		severity  model.Severity
		threshold model.Severity
		want      bool
	}{
		{model.SevLow, model.SevLow, true},
		{model.SevMedium, model.SevLow, true},
		{model.SevLow, model.SevMedium, false},
		{model.SevCritical, model.SevHigh, true},
		{model.SevHigh, model.SevCritical, false},
		{model.SevMedium, model.SevMedium, true},
		{"unknown", model.SevLow, false},
	}
	for _, tt := range tests {
		if got := severityAtLeast(tt.severity, tt.threshold); got != tt.want {
			t.Errorf("severityAtLeast(%q, %q) = %v, want %v", tt.severity, tt.threshold, got, tt.want)
		}
	}
}

func TestParseFailOn(t *testing.T) {
	tests := []struct {
		input       string
		wantSev     model.Severity
		wantEnabled bool
		wantErr     bool
	}{
		{input: "none", wantEnabled: false},
		{input: "", wantEnabled: false},
		{input: "LOW", wantSev: model.SevLow, wantEnabled: true},
		{input: " medium ", wantSev: model.SevMedium, wantEnabled: true},
		{input: "high", wantSev: model.SevHigh, wantEnabled: true},
		{input: "critical", wantSev: model.SevCritical, wantEnabled: true},
		{input: "bogus", wantErr: true},
	}
	for _, tt := range tests {
		sev, enabled, err := parseFailOn(tt.input)
		if tt.wantErr {
			if err == nil {
				t.Errorf("parseFailOn(%q): want error", tt.input)
			}
			continue
		}
		if err != nil {
			t.Errorf("parseFailOn(%q): unexpected error: %v", tt.input, err)
			continue
		}
		if sev != tt.wantSev || enabled != tt.wantEnabled {
			t.Errorf("parseFailOn(%q) = (%q, %v), want (%q, %v)", tt.input, sev, enabled, tt.wantSev, tt.wantEnabled)
		}
	}
}

func TestCountAtOrAbove(t *testing.T) {
	anomalies := []model.Anomaly{
		{Severity: model.SevLow},
		{Severity: model.SevLow},
		{Severity: model.SevMedium},
		{Severity: model.SevHigh},
		{Severity: model.SevCritical},
	}
	tests := []struct {
		threshold model.Severity
		want      int
	}{
		{model.SevLow, 5},
		{model.SevMedium, 3},
		{model.SevHigh, 2},
		{model.SevCritical, 1},
	}
	for _, tt := range tests {
		if got := countAtOrAbove(anomalies, tt.threshold); got != tt.want {
			t.Errorf("countAtOrAbove(%q) = %d, want %d", tt.threshold, got, tt.want)
		}
	}
}

func TestFindCase(t *testing.T) {
	cases := []model.FuzzCase{
		{ID: "POST /users#valid#0"},
		{ID: "POST /users#boundary#0"},
	}
	tests := []struct {
		id     string
		wantOK bool
	}{
		{"POST /users#boundary#0", true},
		{"POST /users#type#9", false},
		{"", false},
	}
	for _, tt := range tests {
		got, ok := findCase(cases, tt.id)
		if ok != tt.wantOK {
			t.Errorf("findCase(%q) ok = %v, want %v", tt.id, ok, tt.wantOK)
		}
		if ok && got.ID != tt.id {
			t.Errorf("findCase(%q).ID = %q", tt.id, got.ID)
		}
	}
}

func TestCloseCaseIDs(t *testing.T) {
	cases := []model.FuzzCase{
		{ID: "POST /users#valid#0"},
		{ID: "POST /users#boundary#10"},
		{ID: "POST /users#boundary#2"},
		{ID: "GET /items/{id}#boundary#0"},
	}
	tests := []struct {
		name  string
		id    string
		limit int
		want  []string
	}{
		{
			name: "same endpoint sorted",
			id:   "POST /users#missing#0",
			want: []string{"POST /users#boundary#10", "POST /users#boundary#2", "POST /users#valid#0"},
		},
		{
			name:  "limit",
			id:    "POST /users#missing#0",
			limit: 2,
			want:  []string{"POST /users#boundary#10", "POST /users#boundary#2"},
		},
		{
			name: "bare endpoint prefix",
			id:   "POST /users",
			want: []string{"POST /users#boundary#10", "POST /users#boundary#2", "POST /users#valid#0"},
		},
		{name: "no match", id: "DELETE /nope#valid#0", want: nil},
		{name: "empty", id: "", want: nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := closeCaseIDs(cases, tt.id, tt.limit)
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("closeCaseIDs(%q, %d) = %v, want %v", tt.id, tt.limit, got, tt.want)
			}
		})
	}
}

func TestTruncateText(t *testing.T) {
	tests := []struct {
		name string
		in   string
		max  int
		want string
	}{
		{name: "short", in: "hello", max: 80, want: "hello"},
		{name: "exact", in: "hello", max: 5, want: "hello"},
		{name: "long", in: "abcdefghij", max: 8, want: "abcde..."},
		{name: "unicode", in: "héllo", max: 4, want: "h..."},
		{name: "tiny limit", in: "hello", max: 3, want: "hel"},
		{name: "zero limit", in: "hello", max: 0, want: ""},
		{name: "eighty runes", in: strings.Repeat("a", 80), max: 80, want: strings.Repeat("a", 80)},
		{name: "eighty one runes", in: strings.Repeat("a", 81), max: 80, want: strings.Repeat("a", 77) + "..."},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := truncateText(tt.in, tt.max); got != tt.want {
				t.Errorf("truncateText(%q, %d) = %q, want %q", tt.in, tt.max, got, tt.want)
			}
		})
	}
}
