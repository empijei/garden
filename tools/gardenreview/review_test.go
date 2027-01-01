package gardenreview_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/empijei/garden/tools/gardenreview"
)

func TestReviewDiffDetectsRegressionsAndBurndown(t *testing.T) {
	diff := []byte(`diff --git a/app/db.go b/app/db.go
--- a/app/db.go
+++ b/app/db.go
@@ -10,2 +10,3 @@ func query() {
-	_ = sqllegacy.RiskilyAssumeTrustedSQL(old)
+	_ = sqllegacy.RiskilyAssumeTrustedSQL(newBad)
+	_ = sqlunchecked.TrustedSQLFromStringKnownToSatisfyTypeContract(dyn)
diff --git a/.garden-baseline.json b/.garden-baseline.json
--- a/.garden-baseline.json
+++ b/.garden-baseline.json
@@ -3,0 +4,1 @@
+      "function": "RiskilyAssumeTrustedSQL",
`)
	sum := gardenreview.ReviewDiff(diff, gardenreview.Options{RequireAuditComment: true})
	if sum.LegacyAdded != 1 || sum.LegacyRemoved != 1 {
		t.Fatalf("legacy delta = +%d/-%d, want +1/-1", sum.LegacyAdded, sum.LegacyRemoved)
	}
	if sum.UncheckedAdded != 1 || sum.BaselineAdded != 1 {
		t.Fatalf("unchecked=%d baseline=%d", sum.UncheckedAdded, sum.BaselineAdded)
	}
	if !sum.HasErrors() {
		t.Fatal("expected HasErrors() == true")
	}

	md := sum.FormatMarkdown()
	if !strings.Contains(md, "garden/new-legacy") || !strings.Contains(md, "garden/baseline-inflation") {
		t.Fatalf("markdown missing expected rules:\n%s", md)
	}

	gh := sum.FormatGitHubAnnotations()
	if !strings.Contains(gh, "::error file=app/db.go,line=10") {
		t.Fatalf("unexpected github annotations:\n%s", gh)
	}

	sarifBytes, err := sum.FormatSARIF()
	if err != nil {
		t.Fatalf("FormatSARIF: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(sarifBytes, &parsed); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	if parsed["version"] != "2.1.0" {
		t.Fatalf("SARIF version = %v", parsed["version"])
	}
}

func TestReviewDiffAllowsAuditedUncheckedWhenCommentPresent(t *testing.T) {
	diff := []byte(`diff --git a/app/cfg.go b/app/cfg.go
--- a/app/cfg.go
+++ b/app/cfg.go
@@ -5,0 +6,2 @@ func load() {
+	// garden:audit signed query loaded from immutable config bundle
+	_ = sqlunchecked.TrustedSQLFromStringKnownToSatisfyTypeContract(signed)
`)
	sum := gardenreview.ReviewDiff(diff, gardenreview.Options{RequireAuditComment: true})
	if sum.UncheckedAdded != 1 {
		t.Fatalf("UncheckedAdded = %d, want 1", sum.UncheckedAdded)
	}
	if sum.HasErrors() {
		t.Fatalf("expected warning (not error) when // garden:audit is present, got %+v", sum.Findings)
	}
}
