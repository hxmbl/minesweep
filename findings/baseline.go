package findings

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"

	"github.com/zeebo/blake3"
)

const currentFingerprintPrefix = "b3:"

// historyDisplaySuffix matches the "@sha12" suffix history mode appends to
// file paths. Baselines must be namespace-agnostic: a working-tree baseline
// entry has to match the same secret discovered through --history.
var historyDisplaySuffix = regexp.MustCompile(`@[0-9a-f]{12}$`)

func normalizeBaselineFile(file string) string {
	return historyDisplaySuffix.ReplaceAllString(file, "")
}

type Baseline struct {
	Version  string                   `json:"version"`
	Findings map[string]BaselineEntry `json:"findings"`
}

// BaselineEntry is the on-disk record for an accepted finding. It never
// stores the raw secret: the map key binds the value with a full BLAKE3
// fingerprint, and ValueToken keeps only a truncated digest so value-less
// entries can still be recognised. Baseline files are routinely committed,
// so writing a live credential into one would defeat the point of the tool.
type BaselineEntry struct {
	File       string `json:"file"`
	Line       int    `json:"line"`
	RuleID     string `json:"rule_id"`
	ValueToken string `json:"value_token,omitempty"`

	// Triage provenance: why the finding was accepted, and by whom/when.
	Reason string `json:"reason,omitempty"`
	Author string `json:"author,omitempty"`
	Date   string `json:"date,omitempty"`
}

// UnmarshalJSON keeps old baselines (where each finding mapped to a location
// string) readable, converting them to the entry form. Old entries had their
// value bound into the fingerprint but recorded no metadata; they are not
// mistaken for value-less entries because their keys lack the b3: prefix.
func (b *Baseline) UnmarshalJSON(data []byte) error {
	type raw struct {
		Version  string                     `json:"version"`
		Findings map[string]json.RawMessage `json:"findings"`
	}
	var r raw
	if err := json.Unmarshal(data, &r); err != nil {
		return err
	}
	b.Version = r.Version
	b.Findings = make(map[string]BaselineEntry, len(r.Findings))
	for k, v := range r.Findings {
		var loc string
		if err := json.Unmarshal(v, &loc); err == nil {
			entry := BaselineEntry{}
			parts := splitLocation(loc)
			if len(parts) > 0 {
				entry.File = parts[0]
			}
			if len(parts) > 1 {
				// Best effort; leave Line at zero when the number is unparseable.
				n := 0
				if _, err := fmt.Sscanf(parts[1], "%d", &n); err != nil {
					n = 0
				}
				entry.Line = n
			}
			b.Findings[k] = entry
			continue
		}
		var e BaselineEntry
		if err := json.Unmarshal(v, &e); err != nil {
			return fmt.Errorf("parse baseline entry %s: %w", k, err)
		}
		b.Findings[k] = e
	}
	return nil
}

// valueToken is a non-reversible marker used only to tell whether a value was
// present when the entry was baselined. The full value lives solely in the
// fingerprint; this token is safe to write to a shared baseline file.
func valueToken(value string) string {
	if value == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(value))
	return "sha256:" + hex.EncodeToString(sum[:])[:12]
}

// valueLess identifies current-format records without value metadata.
// Legacy SHA-256 fingerprints may still match findings with a value.
func valueLess(hash string, entry BaselineEntry) bool {
	return strings.HasPrefix(hash, currentFingerprintPrefix) && entry.ValueToken == ""
}

func LoadBaseline(path string) (*Baseline, error) {
	// Reading a path the caller named is the whole purpose of this function.
	data, err := os.ReadFile(path) //nolint:gosec // caller-specified baseline path
	if err != nil {
		if os.IsNotExist(err) {
			return &Baseline{
				Version:  "1",
				Findings: make(map[string]BaselineEntry),
			}, nil
		}
		return nil, fmt.Errorf("read baseline file: %w", err)
	}

	var b Baseline
	if err := json.Unmarshal(data, &b); err != nil {
		return nil, fmt.Errorf("parse baseline file: %w", err)
	}

	if b.Findings == nil {
		b.Findings = make(map[string]BaselineEntry)
	}
	for _, w := range BaselineWarnings(&b) {
		fmt.Fprintf(os.Stderr, "minesweep: warning: %s\n", w)
	}
	return &b, nil
}

func SaveBaseline(path string, b *Baseline) error {
	if b.Findings == nil {
		b.Findings = make(map[string]BaselineEntry)
	}
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal baseline: %w", err)
	}
	return os.WriteFile(path, data, 0644) //nolint:gosec // standard permissions for CLI output
}

// findingHashInput is separate from BaselineEntry so the fingerprint keeps
// its original field order and shape even as the on-disk entry gains metadata.
// Changing the JSON here would silently invalidate existing baselines.
type findingHashInput struct {
	File   string `json:"file"`
	Line   int    `json:"line"`
	RuleID string `json:"rule_id"`
	Value  string `json:"value,omitempty"`
}

func FindingHash(f Finding) string {
	return currentFingerprintPrefix + findingHash(f, blake3.Sum256)
}

func findingHash(f Finding, hash func([]byte) [32]byte) string {
	entry := findingHashInput{
		File:   normalizeBaselineFile(f.File),
		Line:   f.Line,
		RuleID: f.RuleID,
		Value:  f.Value,
	}
	data, err := json.Marshal(entry)
	if err != nil {
		return ""
	}
	sum := hash(data)
	return fmt.Sprintf("%x", sum)
}

func legacyFindingHash(f Finding) string { return findingHash(f, sha256.Sum256) }

// baselineMatches returns which findings are suppressed and which entries are
// still in use. An accepted occurrence may account for a finding at its
// original line, or for one shifted finding in that same file, not both.
func baselineMatches(findings []Finding, baseline *Baseline) ([]bool, map[string]bool) {
	suppressed := make([]bool, len(findings))
	matched := make(map[string]bool)
	if baseline == nil {
		return suppressed, matched
	}

	// Index eligible entries by path; a candidate never belongs to a different
	// file. Sort within each path to make ambiguous drift deterministic.
	byFile := make(map[string][]string)
	for hash, entry := range baseline.Findings {
		if entry.Line > 0 && !valueLess(hash, entry) {
			file := normalizeBaselineFile(entry.File)
			byFile[file] = append(byFile[file], hash)
		}
	}
	for _, hashes := range byFile {
		sort.Strings(hashes)
	}

	for i, f := range findings {
		if f.Value == "" || suppressed[i] {
			continue
		}
		for _, hash := range []string{FindingHash(f), legacyFindingHash(f)} {
			if matched[hash] {
				continue
			}
			if entry, ok := baseline.Findings[hash]; ok && !valueLess(hash, entry) {
				suppressed[i] = true
				matched[hash] = true
				break
			}
		}
	}
	for i, f := range findings {
		if suppressed[i] || f.Value == "" {
			continue
		}
		for _, hash := range byFile[normalizeBaselineFile(f.File)] {
			if matched[hash] {
				continue
			}
			candidate := f
			candidate.Line = baseline.Findings[hash].Line
			if FindingHash(candidate) != hash && legacyFindingHash(candidate) != hash {
				continue
			}
			suppressed[i] = true
			matched[hash] = true
			break
		}
	}
	return suppressed, matched
}

func FilterNewFindings(findings []Finding, baseline *Baseline) []Finding {
	if baseline == nil {
		return findings
	}
	suppressed, _ := baselineMatches(findings, baseline)

	var newFindings []Finding
	for i, f := range findings {
		if !suppressed[i] {
			newFindings = append(newFindings, f)
		}
	}
	return newFindings
}

func UpdateBaseline(baseline *Baseline, findings []Finding) {
	if baseline.Findings == nil {
		baseline.Findings = make(map[string]BaselineEntry)
	}
	for _, f := range findings {
		if f.Value == "" {
			fmt.Fprintf(os.Stderr, "minesweep: warning: not baselining %s:%d (%s) without a recorded value\n", f.File, f.Line, f.RuleID)
			continue
		}
		hash := FindingHash(f)
		entry := BaselineEntry{
			File:       normalizeBaselineFile(f.File),
			Line:       f.Line,
			RuleID:     f.RuleID,
			ValueToken: valueToken(f.Value),
		}
		if existing, ok := baseline.Findings[hash]; ok {
			// Regeneration must not forget why a finding was accepted.
			entry.Reason = existing.Reason
			entry.Author = existing.Author
			entry.Date = existing.Date
		}
		baseline.Findings[hash] = entry
	}
}

func GetBaselineStats(baseline *Baseline) (total int, files []string) {
	if baseline == nil {
		return 0, nil
	}

	fileSet := make(map[string]bool)
	for _, entry := range baseline.Findings {
		if entry.File != "" {
			fileSet[entry.File] = true
		}
	}

	for f := range fileSet {
		files = append(files, f)
	}
	sort.Strings(files)
	return len(baseline.Findings), files
}

func splitLocation(s string) []string {
	// Split on the last colon to handle Windows paths (e.g. C:\path\file:123).
	// The stored format is always "file:line" where line is numeric.
	idx := strings.LastIndex(s, ":")
	if idx < 0 {
		return []string{s}
	}
	return []string{s[:idx], s[idx+1:]}
}

// BaselineWarnings reports problems with baseline entries, such as value-less
// entries that cannot be used because they lack value evidence.
func BaselineWarnings(b *Baseline) []string {
	if b == nil {
		return nil
	}
	var out []string
	for hash, entry := range b.Findings {
		if valueLess(hash, entry) {
			out = append(out, fmt.Sprintf("baseline entry %s (%s:%d) for rule %q is ignored because it has no recorded value", hash, entry.File, entry.Line, entry.RuleID))
		}
	}
	sort.Strings(out)
	return out
}

// PruneBaseline removes baseline entries that no longer correspond to a current
// finding. It returns the removed entries and mutates the baseline in place.
func PruneBaseline(baseline *Baseline, findings []Finding) []BaselineEntry {
	return PruneBaselineScoped(baseline, findings, false)
}

// PruneBaselineScoped removes baseline entries that no longer correspond to a
// current finding. Residual-object approvals (git-object:*) are kept unless the
// scan actually covered residual objects, because a normal scan cannot observe
// them.
func PruneBaselineScoped(baseline *Baseline, current []Finding, residualCovered bool) []BaselineEntry {
	if baseline == nil || baseline.Findings == nil {
		return nil
	}

	_, matched := baselineMatches(current, baseline)

	var removed []BaselineEntry
	for hash, entry := range baseline.Findings {
		if matched[hash] {
			continue
		}
		if !residualCovered && strings.HasPrefix(entry.File, "git-object:") {
			continue
		}
		removed = append(removed, entry)
		delete(baseline.Findings, hash)
	}
	sort.Slice(removed, func(i, j int) bool {
		if removed[i].File != removed[j].File {
			return removed[i].File < removed[j].File
		}
		if removed[i].Line != removed[j].Line {
			return removed[i].Line < removed[j].Line
		}
		return removed[i].RuleID < removed[j].RuleID
	})
	return removed
}

// PruneReason explains why an entry was pruned, so prune output can say more
// than "no match": line drift and a changed value are different signals.
func PruneReason(entry BaselineEntry, findings []Finding) string {
	fileSeen, lineSeen, ruleSeen := false, false, false
	for _, f := range findings {
		if normalizeBaselineFile(f.File) != entry.File {
			continue
		}
		fileSeen = true
		if f.Line != entry.Line {
			continue
		}
		lineSeen = true
		if f.RuleID == entry.RuleID {
			ruleSeen = true
		}
	}
	switch {
	case !fileSeen:
		return "file no longer has findings"
	case !lineSeen:
		return "line moved"
	case !ruleSeen:
		return "rule no longer reports at this location"
	default:
		return "value changed"
	}
}
