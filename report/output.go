package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"

	"minesweep/findings"
)

func WriteJSON(w io.Writer, report *findings.RiskReport) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(report)
}

type TextOptions struct {
	Verbose  bool
	Color    ColorMode
	Hints    []string
	Snippets bool
	// PathPrefix is applied to finding paths only while rendering terminal
	// output. It does not alter the finding or any machine-readable report.
	PathPrefix string
	// ShowRawValues records that the caller passed --dangerously-show-secrets,
	// so report.CensorReport was skipped and the values below are real. The
	// legend depends on it: announcing "value hidden" while printing the value
	// is the kind of small lie that makes a reader distrust the whole report.
	ShowRawValues bool
}

type severityGroup struct {
	sev      findings.Severity
	label    string
	findings []findings.Finding
}

func WriteText(w io.Writer, report *findings.RiskReport, opts TextOptions) error {
	if report == nil {
		return fmt.Errorf("report is nil")
	}

	tw := &textWriter{w: w}
	p := palette{enabled: colorEnabled(opts.Color, w)}

	if len(report.Findings) == 0 {
		return writeCleanReport(tw, p, report)
	}

	grouped := groupBySeverity(report.Findings)

	writeHeader(tw, p, report)
	writeScoreFactors(tw, p, report, opts)
	writeLegend(tw, p, grouped, opts)
	writeGroups(tw, p, opts, grouped)
	writeBoundaries(tw, p, report, opts)
	writeRiskFactors(tw, p, report, opts)
	writeNextSteps(tw, p, opts)

	return tw.err
}

func writeCleanReport(tw *textWriter, p palette, report *findings.RiskReport) error {
	tw.writeln(p.green("✓") + " No live mines found; the sweep is clear.")
	writeCoverageNotes(tw, p, report, "  ")
	if report.FilesScanned > 0 {
		stats := fmt.Sprintf("%d file", report.FilesScanned)
		if report.FilesScanned != 1 {
			stats += "s"
		}
		if report.DurationMs > 0 {
			stats += fmt.Sprintf(" in %.1fs", float64(report.DurationMs)/1000.0)
		}
		tw.writeln(p.dim("  Scanned " + stats + "."))
	}
	writeIncomplete(tw, p, report)
	return tw.err
}

func writeHeader(tw *textWriter, p palette, report *findings.RiskReport) {
	score := strings.ToUpper(report.RiskScore.Label())
	header := fmt.Sprintf("Risk score: %s (%d/100)", score, int(report.RiskScore))
	switch {
	case report.RiskScore >= findings.RiskScoreCritical:
		tw.writeln(p.boldRed(header) + p.gray(" — live credentials found; rotate them now"))
	case report.RiskScore >= findings.RiskScoreHigh:
		tw.writeln(p.boldYellow(header) + p.gray(" — handle with care; not safe to share publicly or with AI tools"))
	case report.RiskScore >= findings.RiskScoreMedium:
		tw.writeln(p.yellow(header) + p.gray(" — inspect these leads before sharing"))
	default:
		tw.writeln(p.cyan(header) + p.gray(" — check these signals before sharing"))
	}
	tw.writefmt("%s\n\n", pluralize(report.Findings, "finding"))
	writeCounts(tw, p, groupBySeverity(report.Findings))
	writeCoverageNotes(tw, p, report, "")
	writeIncomplete(tw, p, report)
	tw.writeln("")
}

// writeCoverageNotes prints how many files were skipped and why, naming
// examples so a dropped secret in yarn.lock is visible rather than summarized
// away as "vendor".
func writeCoverageNotes(tw *textWriter, p palette, report *findings.RiskReport, indent string) {
	if report.FilesSkipped > 0 {
		tw.writeln(p.dim(fmt.Sprintf("%snote: %d %s skipped by filters and not scanned",
			indent, report.FilesSkipped, pluralWord(report.FilesSkipped, "file"))))
		for _, line := range report.SkippedBy {
			// SkippedBy echoes filenames, and it is printed on a *clean*
			// scan — before any finding exists to draw attention to it. A
			// filename carrying ESC sequences could clear the screen and
			// print a forged "0 files scanned" line into a report that
			// otherwise claims to be clean.
			tw.writeln(p.dim(fmt.Sprintf("%s  - %s", indent, SanitizeTerminalInline(line))))
		}
	}
	if report.FilesFailed > 0 {
		tw.writeln(p.yellow(fmt.Sprintf("%snote: %d %s could not be read and may be unscanned",
			indent, report.FilesFailed, pluralWord(report.FilesFailed, "file"))))
		for _, path := range report.UnreadablePaths {
			tw.writeln(p.yellow(fmt.Sprintf("%s  - %s", indent, SanitizeTerminalInline(path))))
		}
	}
	if report.FindingsSuppressed > 0 {
		tw.writeln(p.yellow(fmt.Sprintf("%snote: %d finding(s) were suppressed by an inline comment or suppression file",
			indent, report.FindingsSuppressed)))
	}
}

func writeIncomplete(tw *textWriter, p palette, report *findings.RiskReport) {
	if !report.Incomplete {
		return
	}
	tw.writeln(p.boldRed("INCOMPLETE SWEEP — parts of the target remain unchecked."))
	for _, reason := range report.IncompleteReasons {
		tw.writeln(p.yellow("  - " + reason))
	}
	if report.FindingsDropped > 0 {
		tw.writeln(p.yellow(fmt.Sprintf("  - %d findings dropped by the --max-findings cap",
			report.FindingsDropped)))
	}
	if report.FindingsDiscarded > 0 {
		// A detector that stops at its budget stops *before* materialising the
		// matches it has not looked at yet, so this is a floor, not a total.
		// Saying so is the point: the previous figure was presented as exact
		// while understating the loss several-fold.
		tw.writeln(p.yellow(fmt.Sprintf("  - at least %d findings dropped by the per-file finding budget "+
			"(detectors stop at their budget, so further matches went uncounted)", report.FindingsDiscarded)))
	}
}

func writeCounts(tw *textWriter, p palette, groups []severityGroup) {
	var parts []string
	for _, g := range groups {
		text := fmt.Sprintf("%d %s", len(g.findings), g.label)
		var styled string
		switch g.sev {
		case findings.SeverityCritical:
			styled = p.boldRed(text)
		case findings.SeverityHigh:
			styled = p.red(text)
		case findings.SeverityMedium:
			styled = p.yellow(text)
		case findings.SeverityLow:
			styled = p.cyan(text)
		default:
			styled = p.gray(text)
		}
		parts = append(parts, styled)
	}
	tw.writeln(strings.Join(parts, p.dim("  ·  ")))
}

// writeScoreFactors explains the risk score under -v. The score is a summary
// judgment; without the arithmetic behind it a reader can only accept it or
// ignore it, and ignoring it is the easier habit to form.
func writeScoreFactors(tw *textWriter, p palette, report *findings.RiskReport, opts TextOptions) {
	if !opts.Verbose || len(report.ScoreFactors) == 0 {
		return
	}
	tw.writeln(sectionTitle(p, "Score factors"))
	for _, f := range report.ScoreFactors {
		tw.writefmt("  %s %s\n", p.dim("•"), SanitizeTerminalInline(f))
	}
	tw.writeln("")
}

func writeLegend(tw *textWriter, p palette, groups []severityGroup, opts TextOptions) {
	seen := map[findings.Action]bool{}
	for _, g := range groups {
		for _, f := range g.findings {
			seen[f.Action] = true
		}
	}
	var legend []string
	if seen[findings.ActionBlock] {
		legend = append(legend, "block: defuse before sharing")
	}
	if seen[findings.ActionRedact] {
		// The legend must not claim a value is hidden when the report is
		// showing it. With --dangerously-show-secrets the caller has already
		// opted in and CensorReport was skipped, so the value under the
		// finding is the real one.
		if opts.ShowRawValues {
			legend = append(legend, "redact: value shown (--dangerously-show-secrets)")
		} else {
			legend = append(legend, "redact: value hidden")
		}
	}
	if seen[findings.ActionWarn] {
		legend = append(legend, "warn: inspect recommended")
	}
	if len(legend) == 0 {
		return
	}
	tw.writeln(p.dim(strings.Join(legend, "  ·  ")))
	tw.writeln("")
}

func writeGroups(tw *textWriter, p palette, opts TextOptions, groups []severityGroup) {
	for _, g := range groups {
		tw.writeln(sectionHeader(p, g.sev, g.label))
		for _, f := range g.findings {
			writeFinding(tw, p, opts, f)
		}
		tw.writeln("")
	}
}

func writeFinding(tw *textWriter, p palette, opts TextOptions, f findings.Finding) {
	action := actionLabel(p, f.Action)
	conf := fmt.Sprintf("%.0f%%", f.Confidence*findings.ConfidenceScale)
	tw.writefmt("  %s %s\n", action, p.bold(SanitizeTerminal(f.Type)))
	displayFile := DisplayFindingPath(opts.PathPrefix, f.File)
	loc := fmt.Sprintf("%s:%d · %s confident", SanitizeTerminalInline(displayFile), f.Line, conf)
	if len(f.Commit) >= 7 {
		loc += fmt.Sprintf(" · commit %s", shortHash(f.Commit))
	}
	tw.writeln("          " + p.dim(loc))
	if f.Author != "" || f.Date != "" {
		// Author names and commit messages come from the repository, so in
		// --history they are whatever a committer chose to write. SanitizeTerminal
		// was documented as covering exactly these two fields and was not
		// applied to them: a commit whose author name carries ESC sequences
		// could repaint the terminal, rewrite the window title, or clear the
		// screen in the middle of a security report.
		who := strings.TrimSpace(SanitizeTerminalInline(f.Author))
		if who != "" {
			who = "by " + who
		}
		tw.writeln(p.dim(fmt.Sprintf("          introduced %s %s", SanitizeTerminalInline(f.Date), who)))
	}
	if f.CommitSummary != "" {
		tw.writefmt("          %s\n", p.dim(wrapText("\""+SanitizeTerminalInline(f.CommitSummary)+"\"", 12)))
	}

	if opts.Snippets && f.SourceLine != "" {
		tw.writeln(p.dim("          Snippet:"))
		// f.SourceLine and f.Context arrive already censored: the report is
		// censored once, in scanAndReport, before any format sees it. This
		// block must not censor again.
		//
		// It used to call censorAllValues on every line, which meant the
		// heuristic in censorSecretSubstrings ran twice over the same text.
		// The heuristic is not idempotent, so the second pass judged a line
		// that the first had already partly rewritten and glued tokens onto
		// neighbouring words — one source line rendered differently for each
		// finding that referenced it, which is precisely what makes a snippet
		// untrustworthy.
		//
		// It also made --dangerously-show-secrets a no-op for snippets: with
		// the flag set, CensorReport is skipped, f.Value is the raw secret,
		// and the unconditional censorAllValues below redacted it anyway. The
		// top rung of the disclosure ladder silently did nothing.
		if f.Context != "" {
			lines := splitLines(f.Context)
			// Find the line with "> " prefix to identify the matching line
			matchingLineIndex := -1
			for i, line := range lines {
				if strings.HasPrefix(line, "> ") {
					matchingLineIndex = i
					break
				}
			}
			// Calculate starting line number based on the finding's line and matching line index
			startLine := f.Line - matchingLineIndex
			if startLine < 1 {
				startLine = 1
			}
			for i, line := range lines {
				// Remove the existing prefix added when the context was built.
				trimmedLine := strings.TrimPrefix(line, "> ")
				trimmedLine = strings.TrimPrefix(trimmedLine, "  ")
				lineNum := startLine + i
				prefix := "  "
				if i == matchingLineIndex {
					prefix = "> "
				}
				// Sanitize first to remove any malicious escape sequences
				sanitizedLine := SanitizeTerminal(trimmedLine)
				tw.writefmt("            %s%4d: %s\n", p.dim(prefix), lineNum,
					p.highlight(sanitizedLine, f.File))
			}
		} else {
			// No context available, just show the source line
			// Sanitize first to remove any malicious escape sequences
			sanitizedLine := SanitizeTerminal(f.SourceLine)
			tw.writefmt("            >%4d: %s\n", f.Line, p.highlight(sanitizedLine, f.File))
		}
	}

	// f.Value has already been through report.CensorReport, so it is a token
	// unless the user explicitly asked for raw values. Verbosity is not a
	// licence to print secrets: it only widens what is shown, not what is
	// disclosed.
	if opts.Verbose && f.Value != "" {
		val := f.Value
		label := "Value"
		if isCensoredToken(val) {
			label = "Value (hashed; --dangerously-show-secrets to reveal)"
		} else if len(val) > 60 {
			val = val[:60] + "..."
		}
		tw.writefmt("          %s: %s\n", label, SanitizeTerminal(val))
	}
	if txt := remediationFor(f); txt != "" {
		tw.writefmt("          %s %s\n", p.cyan("↳"), wrapText(txt, 12))
	} else if f.Reason != "" {
		// Rule descriptions come from rule files, which may live in the
		// scanned repository. Sanitized for the same reason as the fields above.
		tw.writefmt("          %s %s\n", p.cyan("↳"), wrapText(SanitizeTerminalInline(f.Reason), 12))
	}
	if opts.Verbose && f.Context != "" {
		tw.writeln(p.dim("          Context:"))
		for _, line := range splitLines(f.Context) {
			tw.writefmt("            %s\n", p.dim(SanitizeTerminalInline(line)))
		}
	}
}

func writeBoundaries(tw *textWriter, p palette, report *findings.RiskReport, opts TextOptions) {
	if !opts.Verbose || len(report.SafeToShare) == 0 {
		return
	}
	tw.writeln(sectionTitle(p, "Boundary checks"))
	names := make([]string, 0, len(report.SafeToShare))
	for b := range report.SafeToShare {
		names = append(names, b)
	}
	sort.Strings(names)
	for _, b := range names {
		status := p.red("✗ Unsafe")
		if report.SafeToShare[b] {
			status = p.green("✓ Safe")
		}
		tw.writefmt("  %-20s %s\n", SanitizeTerminal(b)+":", status)
	}
	tw.writeln("")
}

func writeRiskFactors(tw *textWriter, p palette, report *findings.RiskReport, opts TextOptions) {
	if !opts.Verbose || len(report.Reasons) == 0 {
		return
	}
	tw.writeln(sectionTitle(p, "Risk factors"))
	for _, r := range report.Reasons {
		tw.writefmt("  %s %s\n", p.yellow("•"), SanitizeTerminalInline(r))
	}
	tw.writeln("")
}

func writeNextSteps(tw *textWriter, p palette, opts TextOptions) {
	hints := opts.Hints
	if len(hints) == 0 {
		hints = []string{"Run with -v to see matched values and context."}
	}
	tw.writeln(sectionTitle(p, "Next steps"))
	for _, h := range hints {
		tw.writefmt("  %s %s\n", p.dim("•"), h)
	}
}

func groupBySeverity(fs []findings.Finding) []severityGroup {
	labels := map[findings.Severity]string{
		findings.SeverityCritical: "critical",
		findings.SeverityHigh:     "high",
		findings.SeverityMedium:   "medium",
		findings.SeverityLow:      "low",
		findings.SeverityInfo:     "info",
	}
	var groups []severityGroup
	for sev := findings.SeverityCritical; sev >= findings.SeverityInfo; sev-- {
		g := severityGroup{sev: sev, label: labels[sev]}
		for _, f := range fs {
			if f.Severity == sev {
				g.findings = append(g.findings, f)
			}
		}
		if len(g.findings) > 0 {
			groups = append(groups, g)
		}
	}
	return groups
}

func sectionHeader(p palette, sev findings.Severity, label string) string {
	title := strings.ToUpper(label)
	var colored string
	switch sev {
	case findings.SeverityCritical:
		colored = p.boldRed(title)
	case findings.SeverityHigh:
		colored = p.bold(title)
	case findings.SeverityMedium:
		colored = p.boldYellow(title)
	default:
		colored = p.dim(title)
	}
	return colored + p.dim(" "+strings.Repeat("─", max(3, 58-len(title))))
}

func sectionTitle(p palette, title string) string {
	return p.dim(strings.Repeat("─", 8) + " " + title + " " + strings.Repeat("─", max(3, 50-len(title))))
}

func actionLabel(p palette, a findings.Action) string {
	s := "[" + string(a) + "]"
	switch a {
	case findings.ActionBlock:
		return p.boldRed(s)
	case findings.ActionRedact:
		return p.cyan(s)
	case findings.ActionWarn:
		return p.yellow(s)
	case findings.ActionAllow:
		return p.green(s)
	default:
		return s
	}
}

const wrapWidth = 96

func wrapText(s string, indent int) string {
	words := strings.Fields(s)
	if len(words) == 0 {
		return ""
	}
	var b strings.Builder
	line := words[0]
	pad := strings.Repeat(" ", indent)
	for _, w := range words[1:] {
		if len(line)+1+len(w) > wrapWidth {
			b.WriteString(line + "\n" + pad)
			line = w
			continue
		}
		line += " " + w
	}
	b.WriteString(line)
	return b.String()
}

func pluralWord(n int, noun string) string {
	if n == 1 {
		return noun
	}
	return noun + "s"
}

func shortHash(sha string) string {
	if len(sha) > 7 {
		return sha[:7]
	}
	return sha
}

func pluralize(items []findings.Finding, noun string) string {
	if len(items) == 1 {
		return "Found 1 " + noun + "."
	}
	return fmt.Sprintf("Found %d %ss.", len(items), noun)
}

type textWriter struct {
	w   io.Writer
	err error
}

func (tw *textWriter) writeln(s string) {
	if tw.err != nil {
		return
	}
	_, tw.err = fmt.Fprintln(tw.w, s)
}

func (tw *textWriter) writefmt(format string, args ...interface{}) {
	if tw.err != nil {
		return
	}
	_, tw.err = fmt.Fprintf(tw.w, format, args...)
}

func splitLines(s string) []string {
	var lines []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			lines = append(lines, s[start:i])
			start = i + 1
		}
	}
	if start < len(s) {
		lines = append(lines, s[start:])
	}
	return lines
}
