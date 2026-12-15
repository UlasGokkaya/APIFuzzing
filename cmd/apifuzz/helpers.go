package main

import (
	"fmt"
	"sort"
	"strings"

	"apifuzz/internal/model"
)

// allCategories is the canonical category order used for defaults, plan
// summaries and "all" expansion.
var allCategories = []model.Category{
	model.CatValid,
	model.CatBoundary,
	model.CatType,
	model.CatMalformed,
	model.CatOverflow,
}

// categoryList renders the valid category names for error messages and flags.
func categoryList() string {
	names := make([]string, len(allCategories))
	for i, cat := range allCategories {
		names[i] = string(cat)
	}
	return strings.Join(names, ",")
}

// isCategory reports whether cat is a known fuzz category.
func isCategory(cat model.Category) bool {
	for _, known := range allCategories {
		if cat == known {
			return true
		}
	}
	return false
}

// parseCategories parses a comma-separated category list. The special value
// "all" selects every category. Parsing is case-insensitive and ignores empty
// entries, but at least one category must remain.
func parseCategories(s string) (map[model.Category]bool, error) {
	set := make(map[model.Category]bool, len(allCategories))
	for _, part := range strings.Split(s, ",") {
		name := strings.ToLower(strings.TrimSpace(part))
		if name == "" {
			continue
		}
		if name == "all" {
			for _, cat := range allCategories {
				set[cat] = true
			}
			continue
		}
		cat := model.Category(name)
		if !isCategory(cat) {
			return nil, fmt.Errorf("unknown category %q (valid: %s, or all)", name, categoryList())
		}
		set[cat] = true
	}
	if len(set) == 0 {
		return nil, fmt.Errorf("no categories selected (valid: %s, or all)", categoryList())
	}
	return set, nil
}

// filterEndpoints keeps endpoints whose "METHOD /path" key contains substr.
// An empty substr keeps every endpoint.
func filterEndpoints(eps []model.Endpoint, substr string) []model.Endpoint {
	if substr == "" {
		return eps
	}
	out := make([]model.Endpoint, 0, len(eps))
	for _, ep := range eps {
		if strings.Contains(ep.Key(), substr) {
			out = append(out, ep)
		}
	}
	return out
}

// filterCases keeps cases in one of cats, optionally restricted to endpoints
// whose key contains endpointSubstr.
func filterCases(cases []model.FuzzCase, cats map[model.Category]bool, endpointSubstr string) []model.FuzzCase {
	out := make([]model.FuzzCase, 0, len(cases))
	for _, c := range cases {
		if !cats[c.Category] {
			continue
		}
		if endpointSubstr != "" && !strings.Contains(c.Endpoint, endpointSubstr) {
			continue
		}
		out = append(out, c)
	}
	return out
}

// severityRank orders severities from least to most severe. Unknown values
// rank below every real severity.
func severityRank(s model.Severity) int {
	switch s {
	case model.SevCritical:
		return 3
	case model.SevHigh:
		return 2
	case model.SevMedium:
		return 1
	case model.SevLow:
		return 0
	default:
		return -1
	}
}

// severityAtLeast reports whether s is at or above threshold.
func severityAtLeast(s, threshold model.Severity) bool {
	rank := severityRank(s)
	return rank >= 0 && rank >= severityRank(threshold)
}

// parseFailOn parses the --fail-on value. It returns the threshold and
// whether the check is enabled; "none" and "" disable it.
func parseFailOn(s string) (model.Severity, bool, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "none":
		return "", false, nil
	case "low":
		return model.SevLow, true, nil
	case "medium":
		return model.SevMedium, true, nil
	case "high":
		return model.SevHigh, true, nil
	case "critical":
		return model.SevCritical, true, nil
	default:
		return "", false, fmt.Errorf("invalid --fail-on %q (valid: none, low, medium, high, critical)", s)
	}
}

// countAtOrAbove counts anomalies whose severity is at or above threshold.
func countAtOrAbove(anomalies []model.Anomaly, threshold model.Severity) int {
	n := 0
	for _, a := range anomalies {
		if severityAtLeast(a.Severity, threshold) {
			n++
		}
	}
	return n
}

// findCase returns the case with the exact ID id.
func findCase(cases []model.FuzzCase, id string) (model.FuzzCase, bool) {
	for _, c := range cases {
		if c.ID == id {
			return c, true
		}
	}
	return model.FuzzCase{}, false
}

// endpointPrefix returns the endpoint portion of a case ID, i.e. everything
// before the first '#'.
func endpointPrefix(caseID string) string {
	if i := strings.IndexByte(caseID, '#'); i >= 0 {
		return caseID[:i]
	}
	return caseID
}

// closeCaseIDs lists case IDs sharing the endpoint prefix of id, sorted and
// capped at limit when limit > 0. It powers the "case not found" hint.
func closeCaseIDs(cases []model.FuzzCase, id string, limit int) []string {
	prefix := endpointPrefix(strings.TrimSpace(id))
	if prefix == "" {
		return nil
	}
	ids := make([]string, 0, 16)
	for _, c := range cases {
		if strings.HasPrefix(c.ID, prefix) {
			ids = append(ids, c.ID)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	sort.Strings(ids)
	if limit > 0 && len(ids) > limit {
		ids = ids[:limit]
	}
	return ids
}

// truncateText shortens s to at most max runes, marking truncation with "...".
func truncateText(s string, max int) string {
	if max <= 0 {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	if max <= 3 {
		return string(runes[:max])
	}
	return string(runes[:max-3]) + "..."
}

// sortedStringKeys returns the keys of m in sorted order.
func sortedStringKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
