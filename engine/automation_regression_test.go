package engine

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"minesweep/findings"
	"minesweep/report"
)

func TestDedupKeepsStrongestFinding(t *testing.T) {
	stronger := findings.Finding{File: "sample.env", Line: 1, Column: 1, RuleID: "z-specific", Value: "example-data", Severity: findings.SeverityCritical, Confidence: 0.8}
	weaker := stronger
	weaker.Severity, weaker.Confidence, weaker.RuleID = findings.SeverityMedium, 0.99, "a-generic"
	repeated := stronger
	repeated.Severity = findings.SeverityLow
	for _, set := range [][]findings.Finding{{weaker, repeated, stronger}, {repeated, stronger, weaker}, {stronger, weaker, repeated}} {
		got := dedupFindings(set, 0)
		if len(got) != 1 || got[0].Severity != stronger.Severity || got[0].RuleID != stronger.RuleID {
			t.Fatalf("expected one critical finding, got %+v", got)
		}
	}
}

func TestDedupPrefersAboveFloorOverBelowFloor(t *testing.T) {
	above := findings.Finding{File: "sample.env", Line: 1, Column: 1, RuleID: "high-conf", Value: "example-data", Severity: findings.SeverityHigh, Confidence: 0.99}
	below := above
	below.Severity, below.Confidence, below.RuleID = findings.SeverityCritical, 0.01, "low-conf"

	got := dedupFindings([]findings.Finding{below, above}, 0.05)
	if len(got) != 1 || got[0].RuleID != above.RuleID {
		t.Fatalf("expected above-floor finding to win, got %+v", got)
	}

	got = dedupFindings([]findings.Finding{above, below}, 0.05)
	if len(got) != 1 || got[0].RuleID != above.RuleID {
		t.Fatalf("expected above-floor finding to win regardless of order, got %+v", got)
	}
}

func TestPEMPrivateKeyGateAndCertificate(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"RSA PRIVATE KEY", "OPENSSH PRIVATE KEY", "PRIVATE KEY", "PGP PRIVATE KEY BLOCK", "CERTIFICATE"} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(dir, name+".pem")
			fixture := "-----BEGIN " + name + "-----\nc2FtcGxl\n-----END " + name + "-----\n"
			writeFixture(t, path, fixture)
			eng, err := New(Config{})
			if err != nil {
				t.Fatal(err)
			}
			rep, err := eng.Run(path)
			if err != nil {
				t.Fatal(err)
			}
			var pem []findings.Finding
			for _, f := range rep.Findings {
				id := f.RuleID
				if id == "ssh-private-key" || id == "pgp-private-key" || id == "google-oauth-private-key" ||
					strings.HasPrefix(id, "generic-pem") || strings.HasSuffix(id, "private-key") {
					pem = append(pem, f)
				}
			}
			gate := findings.Gate{Severity: findings.SeverityHigh}
			if len(pem) != 1 || gate.Passes(pem[0]) != (name != "CERTIFICATE") {
				t.Fatalf("incorrect PEM classification: %+v", pem)
			}
		})
	}
}

func TestJSONPasswordsAreStructuredAndEvidenceIsRedacted(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	first := "velvet lantern spindle"
	second := "paper kite shoelace"
	src := `{"nested":[{"password":` + "\n" + `"` + first + `","unrelated\"password":"ordinary prose","\u0070wd":"` + second + `"}],"passwd":"YOUR_PASSWORD_HERE","empty":{"password":""}}`
	writeFixture(t, path, src)
	eng, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	rep, err := eng.Run(path)
	if err != nil {
		t.Fatal(err)
	}
	var vals []string
	for _, f := range rep.Findings {
		if f.RuleID == "json-password" {
			vals = append(vals, f.Value)
			if f.Line != 2 {
				t.Errorf("JSON password location is line %d, want line 2", f.Line)
			}
		}
	}
	if !slices.Equal(vals, []string{first, second}) {
		t.Fatalf("unexpected JSON findings: %v", vals)
	}
	out, err := json.Marshal(report.CensorReport(rep))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{first, second} {
		if strings.Contains(string(out), secret) {
			t.Fatal("report retained cleartext JSON evidence")
		}
	}
}

func TestWithheldJSONClearsDetectorEvidence(t *testing.T) {
	// A valid JSON file triggers evidence withholding. A base64-encoded AWS key
	// on that same physical line makes the base64 detector attach an uncapped
	// SourceLine/Context; a plaintext secret past byte 512 must not survive.
	aws := "\x41KIAZ7KLMNPQ3RT5XYWW"
	b64 := base64.StdEncoding.EncodeToString([]byte(aws))
	plain := "password=SuperSecretBeyondLimit"
	line := `{"token":"` + b64 + `","pad":"` + strings.Repeat("A", 600) + `","note":"` + plain + `"}`
	path := filepath.Join(t.TempDir(), "config.json")
	writeFixture(t, path, line)

	eng, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	rep, err := eng.Run(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Findings) == 0 {
		t.Fatal("expected at least one finding")
	}
	for _, f := range rep.Findings {
		if f.SourceLine != "" || f.Context != "" {
			t.Fatalf("withheld JSON leaked evidence for %s: source=%q context=%q", f.RuleID, f.SourceLine, f.Context)
		}
	}
	out, err := json.Marshal(report.CensorReport(rep))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), plain) {
		t.Fatal("report retained plaintext from withheld JSON line")
	}
}

func TestShallowHistoryAndDiffBoundaries(t *testing.T) {
	source := initRepo(t)
	base := scopedGitOut(t, source, "rev-parse", "HEAD")
	gitRun(t, source, "branch", "base", base)
	writeFixture(t, filepath.Join(source, "config.pem"), "-----BEGIN "+"PRIVATE KEY-----\nMIItest\n-----END "+"PRIVATE KEY-----\n")
	gitRun(t, source, "add", "config.pem")
	gitRun(t, source, "commit", "-qm", "config change")
	clone := filepath.Join(t.TempDir(), "clone")
	gitRun(t, source, "clone", "-q", "--depth=1", "--no-single-branch", "file://"+filepath.ToSlash(source), clone)
	// Both refs are present, but the parent edge is outside this shallow checkout.
	diff, err := New(Config{DiffMode: true, DiffBase: "origin/base"})
	if err != nil {
		t.Fatal(err)
	}
	rep, err := diff.Run(clone)
	if err != nil || rep.Incomplete || (!containsRule(rep, "ssh-private-key") && !containsRule(rep, "google-oauth-private-key")) {
		t.Fatalf("full HEAD fallback: %+v %v", rep, err)
	}
	history, err := New(Config{HistoryMode: true})
	if err != nil {
		t.Fatal(err)
	}
	rep, err = history.Run(clone)
	if err != nil || !rep.Incomplete || !slices.Contains(rep.IncompleteReasons, ReasonShallowHistory) {
		t.Fatalf("shallow history: %+v %v", rep, err)
	}
}

func TestResidualHistoryUsesObjectIdentityNotInventedPaths(t *testing.T) {
	dir := initRepo(t)
	path := filepath.Join(dir, "local.pem")
	writeFixture(t, path, "-----BEGIN "+"PRIVATE KEY-----\nMIItest\n-----END "+"PRIVATE KEY-----\n")
	sha := scopedGitOut(t, dir, "hash-object", "-w", "--", "local.pem")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	regular, err := New(Config{HistoryMode: true})
	if err != nil {
		t.Fatal(err)
	}
	rep, err := regular.Run(dir)
	if err != nil || containsRule(rep, "ssh-private-key") {
		t.Fatalf("normal history must keep existing ref scope: %v", err)
	}
	local, err := New(Config{HistoryMode: true, IncludeResidualObjects: true})
	if err != nil {
		t.Fatal(err)
	}
	rep, err = local.Run(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range rep.Findings {
		if strings.HasSuffix(f.RuleID, "private-key") && f.ObjectID == sha && f.Commit == "" && f.File == "git-object:"+sha {
			var sarif strings.Builder
			if err := report.WriteSARIF(&sarif, rep, "test"); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(sarif.String(), "git-object%3A") || !strings.Contains(sarif.String(), "no known path") {
				t.Fatal("SARIF must not invent a path")
			}
			return
		}
	}
	t.Fatal("expected a finding attributed only to the residual object")
}

func containsRule(rep *findings.RiskReport, id string) bool {
	if rep == nil {
		return false
	}
	for _, f := range rep.Findings {
		if f.RuleID == id {
			return true
		}
	}
	return false
}

func writeFixture(t *testing.T, path, contents string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
}
