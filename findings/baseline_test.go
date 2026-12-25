package findings

import (
	"encoding/json"
	fx "minesweep/internal/fixtures"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFindingHash(t *testing.T) {
	f := Finding{
		Type:   "AWS Access Key ID",
		File:   ".env",
		Line:   5,
		Value:  fx.AWSAccessKeyID(),
		RuleID: "aws-access-key",
	}

	h1 := FindingHash(f)
	h2 := FindingHash(f)

	if h1 != h2 {
		t.Errorf("expected same hash for same finding, got %s and %s", h1, h2)
	}
	if !strings.HasPrefix(h1, "b3:") || len(strings.TrimPrefix(h1, "b3:")) != 64 {
		t.Errorf("expected BLAKE3 fingerprint (b3: plus 64 hex chars), got %q", h1)
	}
}

func TestFindingHashDifferentValues(t *testing.T) {
	f1 := Finding{Type: "AWS", File: ".env", Line: 5, Value: "key1", RuleID: "aws-key"}
	f2 := Finding{Type: "AWS", File: ".env", Line: 5, Value: "key2", RuleID: "aws-key"}

	if FindingHash(f1) == FindingHash(f2) {
		t.Error("expected different hashes for different values")
	}
}

func TestFindingHashDifferentTypes(t *testing.T) {
	f1 := Finding{Type: "AWS", File: ".env", Line: 5, Value: "key", RuleID: "aws-key"}
	f2 := Finding{Type: "GCP", File: ".env", Line: 5, Value: "key", RuleID: "gcp-key"}

	if FindingHash(f1) == FindingHash(f2) {
		t.Error("expected different hashes for different rule IDs")
	}
}

func TestSaveLoadBaseline(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "baseline.json")

	b := &Baseline{
		Version:  "1",
		Findings: make(map[string]BaselineEntry),
	}
	f1 := Finding{Type: "AWS", File: ".env", Line: 5, Value: "key1", RuleID: "aws-key"}
	f2 := Finding{Type: "GCP", File: "config.yml", Line: 10, Value: "key2", RuleID: "gcp-key"}

	h1 := FindingHash(f1)
	h2 := FindingHash(f2)
	b.Findings[h1] = BaselineEntry{File: ".env", Line: 5}
	b.Findings[h2] = BaselineEntry{File: "config.yml", Line: 10}

	if err := SaveBaseline(path, b); err != nil {
		t.Fatalf("SaveBaseline: %v", err)
	}

	if _, err := os.Stat(path); os.IsNotExist(err) {
		t.Fatal("baseline file not created")
	}

	loaded, err := LoadBaseline(path)
	if err != nil {
		t.Fatalf("LoadBaseline: %v", err)
	}
	if len(loaded.Findings) != 2 {
		t.Fatalf("expected 2 hashes, got %d", len(loaded.Findings))
	}

	if _, ok := loaded.Findings[h1]; !ok {
		t.Errorf("expected hash %s in baseline", h1)
	}
	if _, ok := loaded.Findings[h2]; !ok {
		t.Errorf("expected hash %s in baseline", h2)
	}
}

func TestLoadBaselineMissingFile(t *testing.T) {
	loaded, err := LoadBaseline("/nonexistent/path/baseline.json")
	if err != nil {
		t.Fatalf("LoadBaseline should return empty baseline for missing file, got error: %v", err)
	}
	if len(loaded.Findings) != 0 {
		t.Errorf("expected empty findings, got %d entries", len(loaded.Findings))
	}
}

func TestFilterNewFindings(t *testing.T) {
	existing := &Baseline{
		Version:  "1",
		Findings: make(map[string]BaselineEntry),
	}

	all := []Finding{
		{Type: "AWS", File: ".env", Line: 5, Value: "old_key", RuleID: "aws-key"},
		{Type: "GCP", File: "config.yml", Line: 10, Value: "new_key", RuleID: "gcp-key"},
	}

	UpdateBaseline(existing, all[:1])

	newFindings := FilterNewFindings(all, existing)

	if len(newFindings) != 1 {
		t.Fatalf("expected 1 new finding, got %d", len(newFindings))
	}
	if newFindings[0].Value != "new_key" {
		t.Errorf("expected new_key, got %s", newFindings[0].Value)
	}
}

func TestFilterNewFindingsLegacySHA256Baseline(t *testing.T) {
	finding := Finding{Type: "AWS", File: ".env", Line: 5, Value: "old_key", RuleID: "aws-key"}
	baseline := &Baseline{Version: "1", Findings: map[string]BaselineEntry{legacyFindingHash(finding): {File: ".env", Line: 5}}}

	if got := FilterNewFindings([]Finding{finding}, baseline); len(got) != 0 {
		t.Fatalf("legacy SHA-256 baseline entry did not filter finding: %+v", got)
	}
}

func TestFilterNewFindingsEmptyBaseline(t *testing.T) {
	all := []Finding{
		{Type: "AWS", File: ".env", Line: 5, Value: "key1", RuleID: "aws-key"},
		{Type: "GCP", File: "config.yml", Line: 10, Value: "key2", RuleID: "gcp-key"},
	}

	newFindings := FilterNewFindings(all, nil)

	if len(newFindings) != 2 {
		t.Fatalf("expected 2 new findings with nil baseline, got %d", len(newFindings))
	}
}

func TestUpdateBaseline(t *testing.T) {
	b := &Baseline{
		Version:  "1",
		Findings: make(map[string]BaselineEntry),
	}

	f1 := Finding{Type: "AWS", File: ".env", Line: 5, Value: "old_key", RuleID: "aws-key"}
	b.Findings[FindingHash(f1)] = BaselineEntry{File: ".env", Line: 5}

	newFindings := []Finding{
		{Type: "GCP", File: "config.yml", Line: 10, Value: "new_key", RuleID: "gcp-key"},
	}

	UpdateBaseline(b, newFindings)

	if len(b.Findings) != 2 {
		t.Fatalf("expected 2 hashes after update, got %d", len(b.Findings))
	}
}

func TestGetBaselineStats(t *testing.T) {
	b := &Baseline{
		Version: "1",
		Findings: map[string]BaselineEntry{
			"hash1": {File: ".env", Line: 5},
			"hash2": {File: "config.yml", Line: 10},
			"hash3": {File: ".env", Line: 20},
		},
	}

	total, files := GetBaselineStats(b)
	if total != 3 {
		t.Errorf("expected 3 total, got %d", total)
	}
	if len(files) != 2 {
		t.Errorf("expected 2 files, got %d", len(files))
	}
}

func TestGetBaselineStatsNil(t *testing.T) {
	total, files := GetBaselineStats(nil)
	if total != 0 {
		t.Errorf("expected 0 total, got %d", total)
	}
	if len(files) != 0 {
		t.Errorf("expected 0 files, got %d", len(files))
	}
}

func TestUpdateBaselineNeverWritesRawSecrets(t *testing.T) {
	secret := fx.AWSAccessKeyID()
	f := Finding{Type: "AWS", File: ".env", Line: 5, Value: secret, RuleID: "aws-access-key-id"}
	b := &Baseline{Version: "1", Findings: make(map[string]BaselineEntry)}
	UpdateBaseline(b, []Finding{f})

	entry := b.Findings[FindingHash(f)]
	if entry.ValueToken == "" {
		t.Fatal("value-bearing finding was baselined without recording its value token")
	}

	path := filepath.Join(t.TempDir(), "baseline.json")
	if err := SaveBaseline(path, b); err != nil {
		t.Fatalf("SaveBaseline: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read saved baseline: %v", err)
	}
	if strings.Contains(string(data), secret) {
		t.Fatalf("baseline file contains the raw secret: %s", data)
	}

	changed := f
	changed.Value = secret + "-different"
	if FindingHash(changed) == FindingHash(f) {
		t.Fatal("fingerprint does not bind the secret value")
	}
}

func TestBaselineProvenanceSurvivesRegeneration(t *testing.T) {
	f := Finding{Type: "AWS", File: ".env", Line: 5, Value: "key1", RuleID: "aws-key"}
	hash := FindingHash(f)
	b := &Baseline{
		Version: "1",
		Findings: map[string]BaselineEntry{
			hash: {File: ".env", Line: 5, RuleID: "aws-key", Reason: "accepted by Alice", Author: "alice", Date: "2026-11-22"},
		},
	}
	UpdateBaseline(b, []Finding{f})

	got := b.Findings[hash]
	if got.Reason != "accepted by Alice" || got.Author != "alice" || got.Date != "2026-11-22" {
		t.Fatalf("provenance lost on regeneration: %+v", got)
	}

	path := filepath.Join(t.TempDir(), "baseline.json")
	if err := SaveBaseline(path, b); err != nil {
		t.Fatalf("SaveBaseline: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read saved baseline: %v", err)
	}
	for _, want := range []string{"accepted by Alice", "alice", "2026-11-22"} {
		if !strings.Contains(string(data), want) {
			t.Errorf("saved baseline missing %q: %s", want, data)
		}
	}
}

func TestBaselineWarningsForValueLessEntriesOnly(t *testing.T) {
	valueLess := Finding{Type: "binary", File: "blob.bin", Line: 1, RuleID: "binary-rule"}
	b := &Baseline{
		Version: "1",
		Findings: map[string]BaselineEntry{
			FindingHash(valueLess): {File: "blob.bin", Line: 1, RuleID: "binary-rule"},
		},
	}
	if got := BaselineWarnings(b); len(got) != 1 || !strings.Contains(got[0], "binary-rule") {
		t.Fatalf("expected one value-less warning, got %v", got)
	}

	withValue := Finding{Type: "AWS", File: ".env", Line: 5, Value: "key1", RuleID: "aws-key"}
	UpdateBaseline(b, []Finding{withValue})
	if got := BaselineWarnings(b); len(got) != 1 {
		t.Fatalf("value-bearing entry must not warn, got %v", got)
	}

	// Old baselines recorded no value token but bound the value into a
	// SHA-256 fingerprint; loading one must not warn about every entry.
	var legacy Baseline
	if err := json.Unmarshal([]byte(`{"version":"1","findings":{"deadbeef":".env:5"}}`), &legacy); err != nil {
		t.Fatalf("unmarshal legacy baseline: %v", err)
	}
	if got := BaselineWarnings(&legacy); len(got) != 0 {
		t.Fatalf("legacy baseline should not warn, got %v", got)
	}
}

func TestBaselineSkipsFindingsWithoutValues(t *testing.T) {
	f := Finding{File: "blob.bin", Line: 1, RuleID: "binary-rule"}
	b := &Baseline{Version: "1"}
	UpdateBaseline(b, []Finding{f})
	if len(b.Findings) != 0 {
		t.Fatal("expected a value-less finding to be excluded from the baseline")
	}
	b.Findings[FindingHash(f)] = BaselineEntry{File: f.File, Line: f.Line, RuleID: f.RuleID}
	if got := FilterNewFindings([]Finding{f}, b); len(got) != 1 {
		t.Fatal("a finding without value evidence must still be reported")
	}
	if got := PruneBaseline(b, []Finding{f}); len(got) != 1 {
		t.Fatal("expected prune to remove the inactive record")
	}
}

func TestFilterNewFindingsSurvivesLineShift(t *testing.T) {
	original := Finding{
		Type:     "Password Variable",
		File:     "crates/core/src/harness.rs",
		Line:     484,
		Value:    "self.password",
		RuleID:   "env-password",
		Severity: SeverityHigh,
	}
	b := &Baseline{Version: "1", Findings: make(map[string]BaselineEntry)}
	UpdateBaseline(b, []Finding{original})

	moved := original
	moved.Line = 495 // unrelated edits above the finding
	if got := FilterNewFindings([]Finding{moved}, b); len(got) != 0 {
		t.Fatalf("shifted baselined finding resurfaced: %+v", got)
	}
	if got := FilterNewFindings([]Finding{original}, b); len(got) != 0 {
		t.Fatalf("exact baselined finding resurfaced: %+v", got)
	}

	changedValue := moved
	changedValue.Value = "some_other_reference"
	if got := FilterNewFindings([]Finding{changedValue}, b); len(got) != 1 {
		t.Fatalf("finding with a different value at a shifted line should be new, got %+v", got)
	}
	changedRule := moved
	changedRule.RuleID = "env-token"
	if got := FilterNewFindings([]Finding{changedRule}, b); len(got) != 1 {
		t.Fatalf("finding with a different rule at a shifted line should be new, got %+v", got)
	}
}

func TestFilterNewFindingsSurvivesLineShiftLegacyBaseline(t *testing.T) {
	original := Finding{File: "a.env", Line: 10, Value: "old_key", RuleID: "aws-key"}
	b := &Baseline{
		Version: "1",
		Findings: map[string]BaselineEntry{
			legacyFindingHash(original): {File: original.File, Line: original.Line},
		},
	}

	moved := original
	moved.Line = 4 // lines can move up as well as down
	if got := FilterNewFindings([]Finding{moved}, b); len(got) != 0 {
		t.Fatalf("legacy baseline entry did not survive line shift: %+v", got)
	}
}

func TestFilterNewFindingsExactMatchCountsOccurrences(t *testing.T) {
	original := Finding{File: "settings.json", Line: 1, Column: 10, Value: "same_key", RuleID: "json-password"}
	b := &Baseline{Version: "1", Findings: make(map[string]BaselineEntry)}
	UpdateBaseline(b, []Finding{original})

	second := original
	second.Column = 40
	got := FilterNewFindings([]Finding{original, second}, b)
	if len(got) != 1 || got[0].Column != 40 {
		t.Fatalf("one baselined occurrence should cover one exact-match finding, got %+v", got)
	}
}

func TestFilterNewFindingsShiftedMatchCountsOccurrences(t *testing.T) {
	original := Finding{File: "a.env", Line: 10, Value: "same_key", RuleID: "aws-key"}
	b := &Baseline{Version: "1", Findings: make(map[string]BaselineEntry)}
	UpdateBaseline(b, []Finding{original})

	first := original
	first.Line = 20
	second := original
	second.Line = 30
	got := FilterNewFindings([]Finding{first, second}, b)
	if len(got) != 1 || got[0].Line != 30 {
		t.Fatalf("one baselined occurrence should cover one shifted finding, got %+v", got)
	}
}

func TestBaselineOccurrenceStaysInItsFile(t *testing.T) {
	original := Finding{File: "a.env", Line: 5, Value: "synthetic", RuleID: "sample"}
	b := &Baseline{Version: "1"}
	UpdateBaseline(b, []Finding{original})
	copy := original
	copy.Line++
	otherFile := copy
	otherFile.File = "b.env"
	if got := FilterNewFindings([]Finding{original, copy, otherFile}, b); len(got) != 2 {
		t.Fatal("one accepted occurrence should not suppress both additional occurrences")
	}
	if got := FilterNewFindings([]Finding{otherFile}, b); len(got) != 1 {
		t.Fatal("a baseline must not match a finding in another file")
	}
}

func TestPruneBaselineKeepsShiftedEntry(t *testing.T) {
	keep := Finding{File: "a.env", Line: 5, Value: "key1", RuleID: "aws-key"}
	b := &Baseline{Version: "1", Findings: make(map[string]BaselineEntry)}
	UpdateBaseline(b, []Finding{keep})

	moved := keep
	moved.Line = 500
	if removed := PruneBaseline(b, []Finding{moved}); len(removed) != 0 {
		t.Fatalf("shifted finding should not prune its baseline entry: %+v", removed)
	}
	if len(b.Findings) != 1 {
		t.Fatalf("expected baseline entry to remain, got %d entries", len(b.Findings))
	}
}

func TestPruneBaselineRemovesOnlyStaleEntries(t *testing.T) {
	keep := Finding{Type: "AWS", File: ".env", Line: 5, Value: "key1", RuleID: "aws-key"}
	stale := Finding{Type: "AWS", File: "gone.env", Line: 9, Value: "key2", RuleID: "aws-key"}
	b := &Baseline{
		Version: "1",
		Findings: map[string]BaselineEntry{
			FindingHash(keep):  {File: ".env", Line: 5, RuleID: "aws-key", ValueToken: valueToken(keep.Value), Reason: "still relevant"},
			FindingHash(stale): {File: "gone.env", Line: 9, RuleID: "aws-key", ValueToken: valueToken(stale.Value), Reason: "was a test"},
		},
	}
	removed := PruneBaseline(b, []Finding{keep})
	if len(removed) != 1 || removed[0].File != "gone.env" {
		t.Fatalf("expected one stale removal, got %+v", removed)
	}
	if len(b.Findings) != 1 {
		t.Fatalf("expected one entry left, got %d", len(b.Findings))
	}
	if got := b.Findings[FindingHash(keep)].Reason; got != "still relevant" {
		t.Fatalf("matching entry was altered: %q", got)
	}
	if got := PruneReason(removed[0], []Finding{keep}); got != "file no longer has findings" {
		t.Fatalf("unexpected prune reason: %q", got)
	}

	moved := keep
	moved.Line = 8
	if got := PruneReason(BaselineEntry{File: ".env", Line: 5, RuleID: "aws-key"}, []Finding{moved}); got != "line moved" {
		t.Fatalf("unexpected line-drift reason: %q", got)
	}
	changed := keep
	changed.Value = "different"
	if got := PruneReason(BaselineEntry{File: ".env", Line: 5, RuleID: "aws-key"}, []Finding{changed}); got != "value changed" {
		t.Fatalf("unexpected value-change reason: %q", got)
	}
}

func TestPruneBaselineKeepsResidualEntriesWhenNotCovered(t *testing.T) {
	residual := Finding{File: "git-object:abc123", Line: 1, Value: "secret", RuleID: "aws-key"}
	b := &Baseline{Version: "1", Findings: make(map[string]BaselineEntry)}
	UpdateBaseline(b, []Finding{residual})

	if removed := PruneBaselineScoped(b, nil, false); len(removed) != 0 {
		t.Fatalf("residual entry should be kept when residual scan not covered, got %+v", removed)
	}
	if len(b.Findings) != 1 {
		t.Fatalf("expected residual entry to remain, got %d", len(b.Findings))
	}

	if removed := PruneBaselineScoped(b, nil, true); len(removed) != 1 {
		t.Fatalf("residual entry should be pruned when residual scan covered, got %+v", removed)
	}
}
