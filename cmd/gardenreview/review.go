// Package gardenreview analyzes git diffs / pull requests for garden
// escape-hatch regressions (newly added legacyconversions or
// uncheckedconversions, and manual additions to .garden-baseline.json) and
// emits human-readable PR summaries, GitHub Actions annotations, and SARIF 2.1.0.
package gardenreview

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
)

// Finding describes a single escape-hatch or baseline issue found in a diff.
type Finding struct {
	File     string `json:"file"`
	Line     int    `json:"line"`
	RuleID   string `json:"rule_id"`  // "garden/new-legacy", "garden/new-unchecked", "garden/baseline-inflation"
	Severity string `json:"severity"` // "error" or "warning"
	Message  string `json:"message"`
	Snippet  string `json:"snippet"`
}

// Summary summarizes net escape-hatch changes and findings across a diff.
type Summary struct {
	LegacyAdded       int       `json:"legacy_added"`
	LegacyRemoved     int       `json:"legacy_removed"`
	UncheckedAdded    int       `json:"unchecked_added"`
	UncheckedRemoved  int       `json:"unchecked_removed"`
	BaselineAdded     int       `json:"baseline_added"`
	BaselineRemoved   int       `json:"baseline_removed"`
	Findings          []Finding `json:"findings"`
}

// Options configures diff analysis.
type Options struct {
	// RequireAuditComment requires a "// garden:audit <reason>" comment on or
	// immediately preceding any newly added uncheckedconversions line.
	RequireAuditComment bool
}

// ReviewGitRange runs `git diff -U1 <gitRange>` in dir and analyzes it.
func ReviewGitRange(dir, gitRange string, opts Options) (*Summary, error) {
	args := []string{"diff", "-U1"}
	if strings.TrimSpace(gitRange) != "" {
		args = append(args, gitRange)
	}
	cmd := exec.Command("git", args...)
	if dir != "" {
		cmd.Dir = dir
	}
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	return ReviewDiff(out, opts), nil
}

// ReviewDiff parses unified diff output and reports escape-hatch deltas,
// baseline inflation, and actionable findings.
func ReviewDiff(diff []byte, opts Options) *Summary {
	sum := &Summary{}
	sc := bufio.NewScanner(bytes.NewReader(diff))
	// Allow long lines in diffs.
	sc.Buffer(make([]byte, 0, 64<<10), 2<<20)

	var curFile string
	var newLine int
	var prevAddedLine string
	for sc.Scan() {
		raw := sc.Text()
		if strings.HasPrefix(raw, "+++ b/") {
			curFile = filepath.ToSlash(strings.TrimPrefix(raw, "+++ b/"))
			prevAddedLine = ""
			continue
		}
		if strings.HasPrefix(raw, "+++ /dev/null") {
			curFile = ""
			prevAddedLine = ""
			continue
		}
		if strings.HasPrefix(raw, "@@ ") {
			idx := strings.Index(raw, "+")
			if idx >= 0 {
				rest := raw[idx+1:]
				if sp := strings.IndexAny(rest, ", "); sp >= 0 {
					rest = rest[:sp]
				}
				var n int
				if _, err := fmt.Sscanf(rest, "%d", &n); err == nil {
					newLine = n
				}
			}
			prevAddedLine = ""
			continue
		}
		if curFile == "" {
			continue
		}

		isBaseline := filepath.Base(curFile) == ".garden-baseline.json"
		isGo := strings.HasSuffix(curFile, ".go")

		if strings.HasPrefix(raw, "+") && !strings.HasPrefix(raw, "+++") {
			content := raw[1:]
			trimmed := strings.TrimSpace(content)
			if isBaseline {
				if strings.Contains(trimmed, `"function"`) || strings.Contains(trimmed, `/legacyconversions`) || strings.Contains(trimmed, `/uncheckedconversions`) {
					sum.BaselineAdded++
					sum.Findings = append(sum.Findings, Finding{
						File:     curFile,
						Line:     newLine,
						RuleID:   "garden/baseline-inflation",
						Severity: "error",
						Message:  "manual addition to .garden-baseline.json detected; baseline files may only shrink during burndown unless approved by security owners",
						Snippet:  trimmed,
					})
				}
			} else if isGo {
				if isLegacyLine(trimmed) {
					sum.LegacyAdded++
					sum.Findings = append(sum.Findings, Finding{
						File:     curFile,
						Line:     newLine,
						RuleID:   "garden/new-legacy",
						Severity: "error",
						Message:  "new legacyconversions usage introduced; never add legacyconversions after initial adoption—refactor to safe-by-construction garden idioms",
						Snippet:  trimmed,
					})
				} else if isUncheckedLine(trimmed) {
					sum.UncheckedAdded++
					hasAudit := strings.Contains(trimmed, "// garden:audit") || strings.Contains(prevAddedLine, "// garden:audit")
					sev := "warning"
					msg := "new uncheckedconversions usage introduced; requires security owner review"
					if opts.RequireAuditComment && !hasAudit {
						sev = "error"
						msg = "new uncheckedconversions usage missing required '// garden:audit <reason>' justification comment"
					}
					sum.Findings = append(sum.Findings, Finding{
						File:     curFile,
						Line:     newLine,
						RuleID:   "garden/new-unchecked",
						Severity: sev,
						Message:  msg,
						Snippet:  trimmed,
					})
				}
			}
			prevAddedLine = trimmed
			newLine++
		} else if strings.HasPrefix(raw, "-") && !strings.HasPrefix(raw, "---") {
			trimmed := strings.TrimSpace(raw[1:])
			if isBaseline {
				if strings.Contains(trimmed, `"function"`) || strings.Contains(trimmed, `/legacyconversions`) || strings.Contains(trimmed, `/uncheckedconversions`) {
					sum.BaselineRemoved++
				}
			} else if isGo {
				if isLegacyLine(trimmed) {
					sum.LegacyRemoved++
				} else if isUncheckedLine(trimmed) {
					sum.UncheckedRemoved++
				}
			}
		} else {
			prevAddedLine = strings.TrimSpace(raw)
			newLine++
		}
	}
	return sum
}

func isLegacyLine(trimmed string) bool {
	if strings.HasPrefix(trimmed, "//") {
		return false
	}
	return strings.Contains(trimmed, "/legacyconversions\"") || strings.Contains(trimmed, "RiskilyAssume")
}

func isUncheckedLine(trimmed string) bool {
	if strings.HasPrefix(trimmed, "//") {
		return false
	}
	return strings.Contains(trimmed, "/uncheckedconversions\"") || strings.Contains(trimmed, "FromStringKnownToSatisfyTypeContract")
}

// HasErrors reports whether any finding has severity "error".
func (s *Summary) HasErrors() bool {
	for _, f := range s.Findings {
		if f.Severity == "error" {
			return true
		}
	}
	return false
}

// FormatMarkdown renders a concise PR summary table and findings list.
func (s *Summary) FormatMarkdown() string {
	var b strings.Builder
	b.WriteString("## Garden Escape-Hatch Review\n\n")
	b.WriteString("| Escape Hatch | Added | Removed | Net |\n")
	b.WriteString("| :--- | ---: | ---: | ---: |\n")
	fmt.Fprintf(&b, "| `legacyconversions` | +%d | -%d | %+d |\n", s.LegacyAdded, s.LegacyRemoved, s.LegacyAdded-s.LegacyRemoved)
	fmt.Fprintf(&b, "| `uncheckedconversions` | +%d | -%d | %+d |\n", s.UncheckedAdded, s.UncheckedRemoved, s.UncheckedAdded-s.UncheckedRemoved)
	fmt.Fprintf(&b, "| `.garden-baseline.json` | +%d | -%d | %+d |\n", s.BaselineAdded, s.BaselineRemoved, s.BaselineAdded-s.BaselineRemoved)
	if len(s.Findings) == 0 {
		b.WriteString("\nNo new escape hatches or baseline additions detected.\n")
		return b.String()
	}
	b.WriteString("\n### Findings\n\n")
	for _, f := range s.Findings {
		fmt.Fprintf(&b, "- **[%s] `%s:%d`** (`%s`): %s\n", strings.ToUpper(f.Severity), f.File, f.Line, f.RuleID, f.Message)
	}
	return b.String()
}

// FormatGitHubAnnotations emits GitHub Actions workflow commands for inline PR comments.
func (s *Summary) FormatGitHubAnnotations() string {
	var b strings.Builder
	for _, f := range s.Findings {
		level := "warning"
		if f.Severity == "error" {
			level = "error"
		}
		fmt.Fprintf(&b, "::%s file=%s,line=%d,title=%s::%s\n", level, f.File, f.Line, f.RuleID, f.Message)
	}
	return b.String()
}

// FormatSARIF renders findings in SARIF 2.1.0 JSON format for GitHub Code Scanning.
func (s *Summary) FormatSARIF() ([]byte, error) {
	type sarifMsg struct {
		Text string `json:"text"`
	}
	type sarifRegion struct {
		StartLine int `json:"startLine"`
	}
	type sarifArtifactLoc struct {
		URI string `json:"uri"`
	}
	type sarifPhysLoc struct {
		ArtifactLocation sarifArtifactLoc `json:"artifactLocation"`
		Region           sarifRegion      `json:"region"`
	}
	type sarifLoc struct {
		PhysicalLocation sarifPhysLoc `json:"physicalLocation"`
	}
	type sarifResult struct {
		RuleID    string     `json:"ruleId"`
		Level     string     `json:"level"`
		Message   sarifMsg   `json:"message"`
		Locations []sarifLoc `json:"locations"`
	}
	type sarifDriver struct {
		Name string `json:"name"`
	}
	type sarifTool struct {
		Driver sarifDriver `json:"driver"`
	}
	type sarifRun struct {
		Tool    sarifTool     `json:"tool"`
		Results []sarifResult `json:"results"`
	}
	type sarifLog struct {
		Version string     `json:"version"`
		Schema  string     `json:"$schema"`
		Runs    []sarifRun `json:"runs"`
	}

	results := make([]sarifResult, 0, len(s.Findings))
	for _, f := range s.Findings {
		results = append(results, sarifResult{
			RuleID:  f.RuleID,
			Level:   f.Severity,
			Message: sarifMsg{Text: f.Message},
			Locations: []sarifLoc{{
				PhysicalLocation: sarifPhysLoc{
					ArtifactLocation: sarifArtifactLoc{URI: f.File},
					Region:           sarifRegion{StartLine: f.Line},
				},
			}},
		})
	}
	log := sarifLog{
		Version: "2.1.0",
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Runs: []sarifRun{{
			Tool:    sarifTool{Driver: sarifDriver{Name: "gardenreview"}},
			Results: results,
		}},
	}
	return json.MarshalIndent(log, "", "  ")
}
