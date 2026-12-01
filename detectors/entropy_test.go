package detectors

import (
	"math"
	"strings"
	"testing"

	"minesweep/filesystem"
)

func TestShannonEntropy(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		wantMin float64
		wantMax float64
	}{
		{"empty", "", 0, 0},
		{"single_char", "aaaa", 0, 0.01},
		{"low_entropy", "aaaaaaaaaa", 0, 0.5},
		{"medium_entropy", "abcdefghij", 2.5, 3.5},
		{"high_entropy", "a1b2c3d4e5f6g7h8", 3.5, 4.5},
		{"very_high_entropy", "xK9#mP2$vL8@nQ4w", 3.5, 4.5},
		{"hex_string", "0123456789abcdef", 3.5, 4.0},
		{"base64_like", "SGVsbG8gV29ybGQh", 3.0, 4.0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := shannonEntropy(tt.input)
			if got < tt.wantMin || got > tt.wantMax {
				t.Errorf("shannonEntropy(%q) = %v, want [%v, %v]", tt.input, got, tt.wantMin, tt.wantMax)
			}
		})
	}
}

func TestShannonEntropyUniform(t *testing.T) {
	got := shannonEntropy("abc")
	expected := math.Log2(3)
	if math.Abs(got-expected) > 0.001 {
		t.Errorf("shannonEntropy(\"abc\") = %v, want %v", got, expected)
	}
}

func TestEntropyDetectorHighEntropy(t *testing.T) {
	d := NewEntropyDetector()

	// Use a string with only characters matching extractStringsRe: [A-Za-z0-9\-_+=/]
	longHigh := "aB3dE5gH7jK9mN1pQ3sT5vW8yA2cE4fG6hI0kL2mN4"
	content := "normal config value\n" + longHigh + "\nanother normal line\n"
	file := &filesystem.File{
		Path:    "test.txt",
		Content: []byte(content),
	}
	results := d.Detect(file)
	if len(results) == 0 {
		t.Fatal("expected high-entropy string to be detected")
	}
	found := false
	for _, f := range results {
		if f.Value == longHigh {
			found = true
			if f.Confidence < scoreMinConfidence {
				t.Errorf("confidence %v below threshold", f.Confidence)
			}
		}
	}
	if !found {
		t.Fatal("expected to find specific high-entropy string")
	}
}

func TestEntropyDetectorLowEntropyIgnored(t *testing.T) {
	d := NewEntropyDetector()

	content := "hello world\nfoo bar baz\nthis is normal text\n"
	file := &filesystem.File{
		Path:    "test.txt",
		Content: []byte(content),
	}
	results := d.Detect(file)
	for _, f := range results {
		if f.Confidence >= 0.5 {
			t.Errorf("unexpected high-confidence finding: %s (confidence=%.2f)", f.Value, f.Confidence)
		}
	}
}

func TestEntropyDetectorShortStringsSkipped(t *testing.T) {
	d := NewEntropyDetector()

	content := "a\nbb\nccc\ndddd\neeeee\n"
	file := &filesystem.File{
		Path:    "test.txt",
		Content: []byte(content),
	}
	results := d.Detect(file)
	for _, f := range results {
		if len(f.Value) < entropyMinWordLength {
			t.Errorf("expected min length %d, got %d: %q", entropyMinWordLength, len(f.Value), f.Value)
		}
	}
}

func TestEntropyDetectorBinarySafe(t *testing.T) {
	d := NewEntropyDetector()

	longHigh := "xK9#mP2$vL8@nQ4wR9tY2uI3oP4aS5dF"
	content := "safe line\n" + longHigh + "\nsafe line\n"
	file := &filesystem.File{
		Path:     "test.txt",
		Content:  []byte(content),
		IsBinary: true,
	}
	results := d.Detect(file)
	if len(results) != 0 {
		t.Error("expected 0 findings for binary file")
	}
}

func TestEntropyDetectorLineNumbers(t *testing.T) {
	d := NewEntropyDetector()

	longHigh := "aB3dE5gH7jK9mN1pQ3sT5vW8yA2cE4fG6hI0kL2mN4"
	content := "safe\nsafe\n" + longHigh + "\nsafe\n"
	file := &filesystem.File{
		Path:    "test.txt",
		Content: []byte(content),
	}
	results := d.Detect(file)

	for _, f := range results {
		if f.Value == longHigh {
			if f.Line != 3 {
				t.Errorf("expected line 3, got %d", f.Line)
			}
			return
		}
	}
	t.Fatal("expected to find high-entropy string on line 3")
}

func TestEntropyDetectorKeywordBoost(t *testing.T) {
	d := NewEntropyDetector()

	longHigh := "aB3dE5gH7jK9mN1pQ3sT5vW8yA2cE4fG6hI0kL2mN4"
	content := "api_key " + longHigh + "\n"
	file := &filesystem.File{
		Path:    "test.txt",
		Content: []byte(content),
	}

	resultsWithKeyword := d.Detect(file)

	contentNoKeyword := "value " + longHigh + "\n"
	fileNoKeyword := &filesystem.File{
		Path:    "test.txt",
		Content: []byte(contentNoKeyword),
	}
	resultsNoKeyword := d.Detect(fileNoKeyword)

	if len(resultsWithKeyword) == 0 || len(resultsNoKeyword) == 0 {
		t.Fatalf("expected findings in both cases: keyword=%d no-keyword=%d", len(resultsWithKeyword), len(resultsNoKeyword))
	}

	var confKeyword, confNoKeyword float64
	for _, f := range resultsWithKeyword {
		if f.Value == longHigh {
			confKeyword = f.Confidence
		}
	}
	for _, f := range resultsNoKeyword {
		if f.Value == longHigh {
			confNoKeyword = f.Confidence
		}
	}

	if confKeyword <= confNoKeyword {
		t.Errorf("expected keyword match to boost confidence: with=%v without=%v", confKeyword, confNoKeyword)
	}
}

func TestEntropyDetectorSourceLine(t *testing.T) {
	d := NewEntropyDetector()

	longHigh := "aB3dE5gH7jK9mN1pQ3sT5vW8yA2cE4fG6hI0kL2mN4"
	content := "token " + longHigh + "\n"
	file := &filesystem.File{
		Path:    "test.txt",
		Content: []byte(content),
	}
	// Detectors no longer build surrounding source lines; the engine
	// attaches evidence to the survivors only. The Line field is set
	// so the engine can locate the source later.
	results := d.Detect(file)
	for _, f := range results {
		if f.Value == longHigh {
			if f.SourceLine != "" {
				t.Errorf("expected detector-level source line to be empty (engine attaches it), got %q", f.SourceLine)
			}
			return
		}
	}
	t.Fatal("finding not found")
}

func TestEntropyDetectorSkipsPrivateKeyBlocks(t *testing.T) {
	d := NewEntropyDetector()

	high := "aB3dE5gH7jK9mN1pQ3sT5vW8yA2cE4fG6hI0kL2mN4"
	content := strings.Join([]string{
		"before = " + high,                    // 1: outside, must be reported
		"-----BEGIN OPENSSH PRIVATE KEY-----", // 2: block opens
		high,                                  // 3: body, must be skipped
		high,                                  // 4: body, must be skipped
		"-----END OPENSSH PRIVATE KEY-----",   // 5: block closes
		"after = " + high,                     // 6: outside again, must be reported
		"",
	}, "\n")
	file := &filesystem.File{Path: "id_ed25519", Content: []byte(content)}

	var got []int
	for _, f := range d.Detect(file) {
		if f.Value == high {
			got = append(got, f.Line)
		}
	}
	if len(got) != 2 || got[0] != 1 || got[1] != 6 {
		t.Fatalf("expected findings on lines 1 and 6 only, got %v", got)
	}
}

func TestEntropyDetectorSkipsAllPrivateKeyArmor(t *testing.T) {
	high := "aB3dE5gH7jK9mN1pQ3sT5vW8yA2cE4fG6hI0kL2mN4"
	for _, header := range []string{
		"-----BEGIN PRIVATE KEY-----",
		"-----BEGIN ENCRYPTED PRIVATE KEY-----",
		"-----BEGIN RSA PRIVATE KEY-----",
		"-----BEGIN EC PRIVATE KEY-----",
		"-----BEGIN OPENSSH PRIVATE KEY-----",
	} {
		t.Run(header, func(t *testing.T) {
			end := strings.Replace(header, "BEGIN", "END", 1)
			body := header + "\n" + high + "\n" + high + "\n" + end + "\n"
			file := &filesystem.File{Path: "key.pem", Content: []byte(body)}
			if got := NewEntropyDetector().Detect(file); len(got) != 0 {
				t.Fatalf("expected no entropy findings inside %q, got %v", header, got)
			}
		})
	}
}

// STRM-720: the entropy walker used to claim per-file budget for every body
// line before the engine deduplicated them, so a large key could exhaust the
// budget and starve the structured private-key detection. Skipped lines must
// not touch the budget at all.
func TestEntropyDetectorDoesNotSpendBudgetOnPrivateKeyBlocks(t *testing.T) {
	high := "aB3dE5gH7jK9mN1pQ3sT5vW8yA2cE4fG6hI0kL2mN4"
	lines := []string{"-----BEGIN RSA PRIVATE KEY-----"}
	for i := 0; i < 10; i++ {
		lines = append(lines, high)
	}
	lines = append(lines, "-----END RSA PRIVATE KEY-----", "")
	file := &filesystem.File{Path: "key.pem", Content: []byte(strings.Join(lines, "\n"))}
	file.SetFindingBudget(1)

	if got := NewEntropyDetector().Detect(file); len(got) != 0 {
		t.Fatalf("expected no findings from key body, got %v", got)
	}
	if file.FindingBudgetHit {
		t.Error("key-body lines must not claim the finding budget")
	}
	if file.RemainingFindingBudget() != 1 {
		t.Errorf("remaining budget = %d, want 1", file.RemainingFindingBudget())
	}
}

// A block can also arrive as one escaped line, as YAML/JSON keys usually do.
// It must be skipped without leaving the walker stuck inside a block that
// already closed on the same line.
func TestEntropyDetectorSkipsSingleLinePrivateKey(t *testing.T) {
	high := "aB3dE5gH7jK9mN1pQ3sT5vW8yA2cE4fG6hI0kL2mN4"
	line := `private_key: "-----BEGIN RSA PRIVATE KEY-----\n` + high + `\n-----END RSA PRIVATE KEY-----\n"` + "\n"
	after := "after = " + high + "\n"

	file := &filesystem.File{Path: "config.yml", Content: []byte(line + after)}
	results := NewEntropyDetector().Detect(file)
	for _, f := range results {
		if f.Value == high && f.Line == 1 {
			t.Fatalf("single-line private key was scanned: %v", f)
		}
	}
	if len(results) != 1 || results[0].Line != 2 {
		t.Fatalf("expected only the finding after the key, got %v", results)
	}
}

func TestEntropyDetectorKeywordIsCandidateLocal(t *testing.T) {
	d := NewEntropyDetector()

	// Two high-entropy candidates on one line: keyword belongs to the first
	// assignment only. The second candidate's confidence must not be boosted by
	// unrelated line-wide keyword context.
	first := "aB3dE5gH7jK9mN1pQ3sT5vW8yA2cE4fG6hI0kL2mN4"
	second := "zY8xW6vU4tS2rQ0pO9nM7lK5jI3hG1fE2dC4bA6qR8"
	line := "api_key=" + first + " value=" + second + "\n"
	file := &filesystem.File{Path: "test.txt", Content: []byte(line)}
	results := d.Detect(file)

	find := func(v string) (float64, bool) {
		for _, f := range results {
			if f.Value == v {
				return f.Confidence, true
			}
		}
		return 0, false
	}

	confFirst, okFirst := find(first)
	confSecond, okSecond := find(second)
	if !okFirst || !okSecond {
		t.Fatalf("expected both candidates, got first=%v second=%v results=%+v", okFirst, okSecond, results)
	}
	if confFirst <= confSecond {
		t.Errorf("expected local keyword to boost first candidate only: first=%.2f second=%.2f", confFirst, confSecond)
	}
	if confSecond >= confFirst {
		t.Errorf("unrelated keyword on line influenced second candidate: first=%.2f second=%.2f", confFirst, confSecond)
	}
}
