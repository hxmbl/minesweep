package detectors

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"

	"minesweep/filesystem"
	"minesweep/findings"
)

const jsonPasswordConfidence = 0.8

func jsonPasswordRule() Rule {
	return Rule{
		ID: "json-password", Type: "json", Name: "JSON Password",
		Description: "Password stored as a JSON string", Severity: "medium",
		Tags: []string{"credentials", "password"}, BuiltIn: true,
	}
}

// JSONPasswordDetector reads properties structurally, including escaped keys
// and multiline assignments, rather than matching text inside JSON strings.
type JSONPasswordDetector struct{}

func (JSONPasswordDetector) Name() string { return "json-password" }

func (JSONPasswordDetector) Detect(f *filesystem.File) []findings.Finding {
	// Normal filesystem scans are restricted to .json files. History blobs
	// keep only a representative name (OriginalPath), which may not be the
	// .json path that holds the credential, so gate those on structure instead.
	if f.IsBinary || (!f.UnattributedObject && f.OriginalPath == "" && !strings.EqualFold(filepath.Ext(f.MatchPath()), ".json")) {
		return nil
	}
	content, err := f.GetContent()
	if err != nil || !json.Valid(content) {
		return nil
	}
	// A physical JSON line can contain multiple credentials and can be clipped
	// before output redaction. Keep location evidence, but not JSON line text.
	f.WithholdEvidence = true
	dec := json.NewDecoder(bytes.NewReader(content))
	dec.UseNumber()
	rule := jsonPasswordRule()
	var found []findings.Finding
	var walk func(key string) bool
	walk = func(key string) bool {
		start := int(dec.InputOffset())
		token, err := dec.Token()
		if err != nil {
			return false
		}
		switch v := token.(type) {
		case json.Delim:
			if v != '{' && v != '[' {
				return false
			}
			for dec.More() {
				var name string
				if v == '{' {
					nameToken, err := dec.Token()
					if err != nil {
						return false
					}
					name, _ = nameToken.(string)
				}
				if !walk(name) {
					return false
				}
			}
			_, err := dec.Token()
			return err == nil
		case string:
			if !isJSONPasswordKey(key) || strings.TrimSpace(v) == "" || LooksLikeExample(v) || isJSONPasswordReference(v) {
				return true
			}
			if !f.ClaimFinding() {
				return false
			}
			// Before a property value, InputOffset points at the previous key's end.
			// Skip the colon and whitespace to report the source value's own position.
			end := int(dec.InputOffset())
			offset := bytes.IndexByte(content[start:end], '"') + start
			line, col := f.Lines().LineCol(offset)
			found = append(found, findings.Finding{
				File: f.Path, Line: line, Column: col, Value: v,
				RuleID: rule.ID, Type: rule.Name, Severity: findings.SeverityMedium,
				Confidence: jsonPasswordConfidence, Reason: rule.Description, Tags: rule.Tags,
			})
		}
		return true
	}
	walk("")
	return found
}

func isJSONPasswordKey(key string) bool {
	switch strings.ToLower(key) {
	case "password", "passwd", "pwd":
		return true
	default:
		return false
	}
}

// isJSONPasswordReference reports whole-value placeholders that reference a
// secret elsewhere rather than containing one.
func isJSONPasswordReference(v string) bool {
	s := strings.TrimSpace(v)
	if len(s) < 2 {
		return false
	}
	switch {
	case strings.HasPrefix(s, "${") && strings.HasSuffix(s, "}"):
		return strings.Count(s, "${") == 1 && strings.Count(s, "}") == 1
	case strings.HasPrefix(s, "{{") && strings.HasSuffix(s, "}}"):
		return strings.Count(s, "{{") == 1 && strings.Count(s, "}}") == 1
	case strings.HasPrefix(s, "%") && strings.HasSuffix(s, "%") && len(s) > 2:
		return strings.Count(s, "%") == 2
	case s[0] == '$' && isUpperEnvRef(s[1:]):
		return true
	default:
		return false
	}
}

func isUpperEnvRef(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		if (r >= 'A' && r <= 'Z') || r == '_' || (i > 0 && r >= '0' && r <= '9') {
			continue
		}
		return false
	}
	return true
}
