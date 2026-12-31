package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestResolveRulesDir_IgnoresUntrustedDefaultRulesDir(t *testing.T) {
	wd := t.TempDir()
	t.Setenv("MINESWEEP_TRUST_FILE", filepath.Join(t.TempDir(), "trust"))
	if err := os.Mkdir(filepath.Join(wd, "rules"), 0o755); err != nil {
		t.Fatal(err)
	}

	resolved, disable, warning := resolveRulesDir("rules", wd, false)
	if resolved != "" || !disable {
		t.Fatalf("resolved=%q disable=%v, want empty+disabled", resolved, disable)
	}
	for _, want := range []string{"ignoring rules directory", "--rules", "minesweep trust"} {
		if !strings.Contains(warning, want) {
			t.Fatalf("warning missing %q:\n%s", want, warning)
		}
	}
}

func TestResolveRulesDir_AllowsExplicitRulesDir(t *testing.T) {
	wd := t.TempDir()
	t.Setenv("MINESWEEP_TRUST_FILE", filepath.Join(t.TempDir(), "trust"))
	if err := os.Mkdir(filepath.Join(wd, "rules"), 0o755); err != nil {
		t.Fatal(err)
	}

	resolved, disable, warning := resolveRulesDir("rules", wd, true)
	if resolved != filepath.Join(wd, "rules") || disable || warning != "" {
		t.Fatalf("resolved=%q disable=%v warning=%q", resolved, disable, warning)
	}
}

func TestResolveRulesDir_AllowsTrustedDefaultRulesDir(t *testing.T) {
	wd := t.TempDir()
	trustFile := filepath.Join(t.TempDir(), "trust")
	if err := os.WriteFile(trustFile, []byte(wd+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MINESWEEP_TRUST_FILE", trustFile)
	if err := os.Mkdir(filepath.Join(wd, "rules"), 0o755); err != nil {
		t.Fatal(err)
	}

	resolved, disable, warning := resolveRulesDir("rules", wd, false)
	if resolved != filepath.Join(wd, "rules") || disable || warning != "" {
		t.Fatalf("resolved=%q disable=%v warning=%q", resolved, disable, warning)
	}
}

func TestResolveRulesDir_NoWarningWhenDefaultRulesDirMissing(t *testing.T) {
	wd := t.TempDir()
	t.Setenv("MINESWEEP_TRUST_FILE", filepath.Join(t.TempDir(), "trust"))

	resolved, disable, warning := resolveRulesDir("rules", wd, false)
	if resolved != filepath.Join(wd, "rules") || disable || warning != "" {
		t.Fatalf("resolved=%q disable=%v warning=%q", resolved, disable, warning)
	}
}
