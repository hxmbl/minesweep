package report

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"minesweep/findings"
)

func TestDisplayFindingPath(t *testing.T) {
	original := filepath.Join("src", "app.ts")
	for _, prefix := range []string{"", ".", "./", filepath.Join("sub", "..")} {
		if got := DisplayFindingPath(prefix, original); got != original {
			t.Errorf("prefix %q changed the current-directory path to %q", prefix, got)
		}
	}

	want := filepath.Join("path with spaces", "src", "app.ts")
	if got := DisplayFindingPath("path with spaces", original); got != want {
		t.Errorf("DisplayFindingPath = %q, want %q", got, want)
	}
	absolute := filepath.Join(string(filepath.Separator), "already", "absolute")
	if got := DisplayFindingPath("sub", absolute); got != absolute {
		t.Errorf("absolute path changed to %q", got)
	}
	if got := DisplayFindingPath("sub", "git-object:abc123"); got != "git-object:abc123" {
		t.Errorf("pathless object identifier changed to %q", got)
	}
}

func TestWriteTextPathPrefixDoesNotMutateFinding(t *testing.T) {
	rep := findings.GenerateRiskReport([]findings.Finding{{
		Type:     "AWS Access Key ID",
		Severity: findings.SeverityCritical,
		File:     filepath.Join("src", "app.ts"),
		Line:     1,
		RuleID:   "aws-access-key-id",
	}}, nil)
	var buf bytes.Buffer
	if err := WriteText(&buf, &rep, TextOptions{Color: ColorNever, PathPrefix: "path with spaces"}); err != nil {
		t.Fatalf("WriteText: %v", err)
	}
	want := filepath.Join("path with spaces", "src", "app.ts") + ":1"
	if !strings.Contains(buf.String(), want) {
		t.Errorf("text report did not contain %q:\n%s", want, buf.String())
	}
	if rep.Findings[0].File != filepath.Join("src", "app.ts") {
		t.Errorf("rendering mutated the finding path to %q", rep.Findings[0].File)
	}
}

func TestDisplayPathPrefixesDoNotChangeSARIF(t *testing.T) {
	rep := sampleReport()
	var before bytes.Buffer
	if err := WriteSARIF(&before, &rep, "test"); err != nil {
		t.Fatalf("WriteSARIF before: %v", err)
	}

	var text bytes.Buffer
	if err := WriteText(&text, &rep, TextOptions{Color: ColorNever, PathPrefix: "sub"}); err != nil {
		t.Fatalf("WriteText: %v", err)
	}
	dashboard := GenerateDashboard(&rep)
	dashboard.PathPrefix = "sub"
	var dashboardOut bytes.Buffer
	if err := WriteDashboard(&dashboardOut, dashboard, true); err != nil {
		t.Fatalf("WriteDashboard: %v", err)
	}

	var after bytes.Buffer
	if err := WriteSARIF(&after, &rep, "test"); err != nil {
		t.Fatalf("WriteSARIF after: %v", err)
	}
	if !bytes.Equal(before.Bytes(), after.Bytes()) {
		t.Errorf("display rendering changed SARIF output:\nbefore:\n%s\nafter:\n%s", before.String(), after.String())
	}
}

func TestWriteDashboardPathPrefixDoesNotMutateFinding(t *testing.T) {
	rep := findings.GenerateRiskReport([]findings.Finding{{
		Type:     "AWS Access Key ID",
		Severity: findings.SeverityCritical,
		File:     filepath.Join("src", "app.ts"),
		Line:     1,
		RuleID:   "aws-access-key-id",
	}}, nil)
	dashboard := GenerateDashboard(&rep)
	dashboard.PathPrefix = "sub"
	var buf bytes.Buffer
	if err := WriteDashboard(&buf, dashboard, true); err != nil {
		t.Fatalf("WriteDashboard: %v", err)
	}
	want := filepath.Join("sub", "src", "app.ts")
	if !strings.Contains(buf.String(), want) {
		t.Errorf("dashboard did not contain %q:\n%s", want, buf.String())
	}
	if rep.Findings[0].File != filepath.Join("src", "app.ts") {
		t.Errorf("rendering mutated the finding path to %q", rep.Findings[0].File)
	}
}
