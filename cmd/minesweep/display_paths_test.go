package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"minesweep/engine"
	"minesweep/findings"
	fx "minesweep/internal/fixtures"
)

func setupDisplayPathScanTest(t *testing.T) {
	t.Helper()
	oldCfg := cfg
	oldNoPager := noPager
	oldWatchMode := watchMode
	oldOutputJSON := outputJSON
	oldOutputSARIF := outputSARIF
	oldOutputDashboard := outputDashboard
	oldShowAnnotations := showAnnotations
	oldShowSnippets := showSnippets
	oldColorMode := colorMode
	t.Cleanup(func() {
		cfg = oldCfg
		noPager = oldNoPager
		watchMode = oldWatchMode
		outputJSON = oldOutputJSON
		outputSARIF = oldOutputSARIF
		outputDashboard = oldOutputDashboard
		showAnnotations = oldShowAnnotations
		showSnippets = oldShowSnippets
		colorMode = oldColorMode
	})

	cfg = engine.Config{MaxFindings: -1, FailOn: "info"}
	noPager = true
	watchMode = false
	outputJSON = false
	outputSARIF = false
	outputDashboard = false
	showAnnotations = false
	showSnippets = false
	colorMode = "never"
}

func writeDisplayPathFixture(t *testing.T, root, rel string) {
	t.Helper()
	path := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	body := "AWS_ACCESS_KEY_ID=" + fx.AWSAccessKeyID() + "\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// captureDisplayPathScan runs the real scan/report path with stdout redirected
// to a regular file. A regular file also keeps the interactive pager out of the
// test, while preserving the same renderer used by the command.
func captureDisplayPathScan(t *testing.T, scanPath, target string) (int, string) {
	t.Helper()
	outPath := filepath.Join(t.TempDir(), "stdout.txt")
	out, err := os.Create(outPath)
	if err != nil {
		t.Fatal(err)
	}
	code, scanErr := func() (int, error) {
		oldStdout := os.Stdout
		os.Stdout = out
		defer func() { os.Stdout = oldStdout }()
		return scanAndReport(scanPath, target)
	}()
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
	if scanErr != nil {
		t.Fatalf("scanAndReport: %v", scanErr)
	}
	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	return code, string(data)
}

func TestScanDisplayPathCurrentDirectoryUnchanged(t *testing.T) {
	setupDisplayPathScanTest(t)
	root := t.TempDir()
	writeDisplayPathFixture(t, root, filepath.Join("src", "app.env"))
	t.Chdir(root)

	code, out := captureDisplayPathScan(t, root, ".")
	if code == 0 {
		t.Fatal("expected the fixture finding to be reported")
	}
	location := filepath.Join("src", "app.env") + ":1"
	if !strings.Contains(out, "\n          "+location) {
		t.Errorf("current-directory scan did not print %q:\n%s", location, out)
	}
	if strings.Contains(out, "\n          ."+string(filepath.Separator)+location) {
		t.Errorf("current-directory scan gained a ./ prefix:\n%s", out)
	}
}

func TestScanDisplayPathSubfolderAndSpaces(t *testing.T) {
	setupDisplayPathScanTest(t)
	for _, target := range []string{filepath.Join("path", "to", "sub"), "path with spaces"} {
		t.Run(target, func(t *testing.T) {
			root := t.TempDir()
			writeDisplayPathFixture(t, root, filepath.Join(target, "src", "app.env"))
			t.Chdir(root)

			code, out := captureDisplayPathScan(t, filepath.Join(root, target), target)
			if code == 0 {
				t.Fatal("expected the fixture finding to be reported")
			}
			location := filepath.Join(target, "src", "app.env") + ":1"
			if !strings.Contains(out, "\n          "+location) {
				t.Errorf("subfolder scan did not print %q:\n%s", location, out)
			}
			oldLocation := "\n          " + filepath.Join("src", "app.env") + ":1"
			if strings.Contains(out, oldLocation) {
				t.Errorf("subfolder scan still prints a scan-root-relative path:\n%s", out)
			}
		})
	}
}

func TestScanDisplayPathSingleFile(t *testing.T) {
	setupDisplayPathScanTest(t)
	root := t.TempDir()
	target := filepath.Join("path", "to", "sub", "src", "app.env")
	writeDisplayPathFixture(t, root, target)
	t.Chdir(root)

	code, out := captureDisplayPathScan(t, filepath.Join(root, target), target)
	if code == 0 {
		t.Fatal("expected the fixture finding to be reported")
	}
	if !strings.Contains(out, "\n          "+target+":1") {
		t.Errorf("single-file scan did not print the typed path %q:\n%s", target, out)
	}
}

func TestScanDisplayPathBaselineFromBeforeChangeStillApplies(t *testing.T) {
	setupDisplayPathScanTest(t)
	root := t.TempDir()
	target := filepath.Join("path", "to", "sub")
	writeDisplayPathFixture(t, root, filepath.Join(target, "src", "app.env"))
	t.Chdir(root)

	// Record the baseline through the engine, before any display-only path
	// transformation. Its entries therefore use the historical scan-root-
	// relative path, exactly as baselines written by the previous version did.
	baselinePath := filepath.Join(root, "baseline.json")
	baselineCfg := engine.Config{
		MaxFindings:    -1,
		FailOn:         "info",
		BaselineFile:   baselinePath,
		UpdateBaseline: true,
	}
	eng, err := engine.New(baselineCfg)
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	rep, err := eng.Run(filepath.Join(root, target))
	if err != nil {
		t.Fatalf("baseline scan: %v", err)
	}
	if len(rep.Findings) == 0 {
		t.Fatal("baseline fixture produced no findings")
	}
	baseline, err := findings.LoadBaseline(baselinePath)
	if err != nil {
		t.Fatalf("load baseline: %v", err)
	}
	oldPath := filepath.Join("src", "app.env")
	foundOldPath := false
	for _, entry := range baseline.Findings {
		if entry.File == oldPath {
			foundOldPath = true
			break
		}
	}
	if !foundOldPath {
		t.Fatalf("baseline does not contain the old path %q: %+v", oldPath, baseline.Findings)
	}

	cfg = engine.Config{MaxFindings: -1, FailOn: "info", BaselineFile: baselinePath}
	code, out := captureDisplayPathScan(t, filepath.Join(root, target), target)
	if code != 0 {
		t.Errorf("baselined scan exit code = %d, want 0:\n%s", code, out)
	}
	if !strings.Contains(out, "No live mines found") {
		t.Errorf("baselined finding was reported again:\n%s", out)
	}
	if strings.Contains(out, "AWS Access Key ID") {
		t.Errorf("baselined finding appeared in the text report:\n%s", out)
	}
}

func TestScanDisplayPathSuppressionFromBeforeChangeStillApplies(t *testing.T) {
	setupDisplayPathScanTest(t)
	root := t.TempDir()
	target := filepath.Join("path", "to", "sub")
	writeDisplayPathFixture(t, root, filepath.Join(target, "src", "app.env"))
	t.Chdir(root)

	suppressionPath := filepath.Join(root, "suppress.json")
	list := &findings.SuppressionList{Version: "1", Suppression: []findings.Suppression{{
		ID:     "old scan-root-relative path",
		RuleID: "aws-access-key-id",
		File:   filepath.Join("src", "app.env"),
	}}}
	if err := findings.SaveSuppressions(suppressionPath, list); err != nil {
		t.Fatalf("save suppressions: %v", err)
	}
	cfg = engine.Config{MaxFindings: -1, FailOn: "info", SuppressFile: suppressionPath}

	code, out := captureDisplayPathScan(t, filepath.Join(root, target), target)
	if code != 0 {
		t.Errorf("suppressed scan exit code = %d, want 0:\n%s", code, out)
	}
	if !strings.Contains(out, "No live mines found") {
		t.Errorf("suppressed finding was reported again:\n%s", out)
	}
	if strings.Contains(out, "AWS Access Key ID") {
		t.Errorf("suppressed finding appeared in the text report:\n%s", out)
	}
}

func TestScanDisplayPathSARIFKeepsOriginalPaths(t *testing.T) {
	setupDisplayPathScanTest(t)
	root := t.TempDir()
	target := filepath.Join("path", "to", "sub")
	writeDisplayPathFixture(t, root, filepath.Join(target, "src", "app.env"))
	t.Chdir(root)
	outputSARIF = true

	_, out := captureDisplayPathScan(t, filepath.Join(root, target), target)
	originalURI := filepath.ToSlash(filepath.Join("src", "app.env"))
	if !strings.Contains(out, `"uri": "`+originalURI+`"`) {
		t.Errorf("SARIF did not retain the engine path %q:\n%s", originalURI, out)
	}
	prefixedURI := filepath.ToSlash(filepath.Join(target, "src", "app.env"))
	if strings.Contains(out, prefixedURI) {
		t.Errorf("SARIF was changed by the display prefix %q:\n%s", prefixedURI, out)
	}
}
