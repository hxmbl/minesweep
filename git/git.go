// Package git provides git-related operations for MineSweep
package git

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

// sanitizeBranchName validates and sanitizes a git branch name to prevent command injection
func SanitizeBranchName(name string) (string, error) {
	// Git branch names can contain: a-z, A-Z, 0-9, -, _, ., /
	// They cannot contain: spaces, ;, |, &, $, `, >, <, etc.
	validBranchPattern := regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9\-_.\/]*$`)
	if name == "" {
		return "main", nil
	}
	if !validBranchPattern.MatchString(name) {
		return "", fmt.Errorf("branch name contains invalid characters")
	}
	// Additional check: ensure no shell metacharacters
	for _, char := range name {
		if char == ';' || char == '|' || char == '&' || char == '$' || char == '`' ||
			char == '>' || char == '<' || char == '(' || char == ')' || char == '\n' {
			return "", fmt.Errorf("branch name contains shell metacharacters")
		}
	}
	return name, nil
}

// TopLevel returns the absolute path of the repository working tree root
// containing path (or "" if not a git repo).
func TopLevel(path string) string {
	cmd := exec.Command("git", "rev-parse", "--show-toplevel")
	cmd.Dir = path
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// resolveDiffBaseRef finds a commit for baseBranch, trying the local ref first
// and then the corresponding remote-tracking ref. GitHub Actions checkouts
// usually have origin/main but no local main; without the second candidate
// every PR silently fell back to a full-repo scan.
func resolveDiffBaseRef(top, base string) string {
	candidates := []string{base}
	if !strings.HasPrefix(base, "origin/") && !strings.HasPrefix(base, "refs/") {
		candidates = append(candidates, "origin/"+base)
	}
	for _, ref := range candidates {
		sanitized, err := SanitizeBranchName(ref)
		if err != nil {
			continue
		}
		probe := exec.Command("git", "rev-parse", "--verify", "--quiet", sanitized+"^{commit}") //nolint:gosec // branch name sanitized by SanitizeBranchName
		probe.Dir = top
		if probe.Run() == nil {
			return sanitized
		}
	}
	return ""
}

// GetDiffFiles returns the list of files changed between baseBranch and HEAD,
// relative to the repository top-level directory. A local ref is preferred,
// then origin/<base>. If neither resolves, the caller is warned and the current
// tree is scanned rather than silently changing scope.
func GetDiffFiles(root string, baseBranch string) ([]string, error) {
	if baseBranch == "" {
		baseBranch = "main"
	}

	// Sanitize branch name to prevent command injection
	sanitizedBranch, err := SanitizeBranchName(baseBranch)
	if err != nil {
		return nil, fmt.Errorf("invalid branch name: %w", err)
	}

	// git prints paths relative to the repo root regardless of cwd, so run
	// from the top level to make the returned paths unambiguous.
	top := TopLevel(root)
	if top == "" {
		return nil, fmt.Errorf("not a git repository: %s", root)
	}

	baseRef := resolveDiffBaseRef(top, sanitizedBranch)
	if baseRef != "" {
		// Probe the merge base explicitly: status 1 distinguishes a missing
		// boundary from other Git failures without matching localized stderr.
		base, mergeErr := gitCmd(top, "merge-base", baseRef, "HEAD").Output()
		if mergeErr == nil {
			sha := strings.TrimSpace(string(base))
			if !ValidSHA(sha) {
				return nil, fmt.Errorf("git merge-base returned an invalid object ID")
			}
			// Include type changes and renames, but not deleted paths or gitlinks.
			cmd := nameListCommand(top, "diff", "--raw", "-z", "--diff-filter=ACMRT", sha, "HEAD", "--")
			out, err := cmd.Output()
			if err != nil {
				return nil, fmt.Errorf("git diff --raw %q: %w", baseRef, err)
			}
			return parseDiffRawBlobPaths(out), nil
		}
		var exitErr *exec.ExitError
		if !errors.As(mergeErr, &exitErr) || exitErr.ExitCode() != 1 {
			return nil, fmt.Errorf("git merge-base %q: %w", baseRef, mergeErr)
		}
		shallow, err := IsShallow(top)
		if err != nil {
			return nil, err
		}
		if !shallow {
			return nil, fmt.Errorf("no merge base with %q", baseRef)
		}
		fmt.Fprintf(os.Stderr, "minesweep: warning: merge base with %q is unavailable in this shallow checkout; falling back to a full-repo scan of HEAD\n", baseBranch)
	} else {
		fmt.Fprintf(os.Stderr, "minesweep: warning: diff base %q could not be resolved locally or on a remote; falling back to a full-repo scan of HEAD\n", baseBranch)
	}
	// Enumerate blobs at HEAD without assuming a particular object format or
	// fetching. Gitlinks are not files and are not in this checkout's scope.
	out, err := gitCmd(top, "ls-tree", "-rz", "--full-tree", "HEAD").Output()
	if err != nil {
		return nil, fmt.Errorf("list files at HEAD: %w", err)
	}
	var files []string
	for _, entry := range strings.Split(string(out), "\x00") {
		metadata, path, ok := strings.Cut(entry, "\t")
		fields := strings.Fields(metadata)
		if ok && len(fields) == 3 && fields[1] == "blob" {
			files = append(files, path)
		}
	}
	return files, nil
}

// IsShallow reports whether Git has deliberately omitted commit ancestry.
func IsShallow(root string) (bool, error) {
	out, err := gitCmd(root, "rev-parse", "--is-shallow-repository").Output()
	if err != nil {
		return false, fmt.Errorf("check shallow Git history: %w", err)
	}
	switch strings.TrimSpace(string(out)) {
	case "true":
		return true, nil
	case "false":
		return false, nil
	default:
		return false, fmt.Errorf("git returned an unknown shallow-repository state")
	}
}

// nameListCommand builds a git invocation that lists paths NUL-separated and
// unquoted.
//
// Both details are load-bearing. `git diff --name-only` C-quotes any path
// containing a non-ASCII byte, so a file named café-secrets.env came back as
// the literal text "caf\303\251-secrets.env" — quotes and backslashes included.
// That path matches nothing on disk and nothing in the object store, so the
// file was silently never scanned: in --staged mode, which is what the
// pre-commit hook runs, a staged credential in a file with a non-ASCII name
// passed the hook. A newline in a filename was worse, since it split one path
// into two.
func nameListCommand(dir string, args ...string) *exec.Cmd {
	full := append([]string{"-c", "core.quotePath=false"}, args...)
	cmd := exec.Command("git", full...) //nolint:gosec // fixed subcommands; branch names are sanitized, paths are NUL-split
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_NO_LAZY_FETCH=1", "GIT_NO_REPLACE_OBJECTS=1")
	return cmd
}

// GetStagedFiles returns the list of staged files, relative to the repository
// top-level directory.
func GetStagedFiles(root string) ([]string, error) {
	top := TopLevel(root)
	if top == "" {
		return nil, fmt.Errorf("not a git repository: %s", root)
	}

	// --diff-filter=ACM excluded renames. Rename detection is on by default, so
	// `git mv secret.env renamed.env` produced a single R entry and the file —
	// holding every byte of the secret, unchanged — was skipped entirely by
	// --staged. R is now included; deletions and gitlinks still are not.
	cmd := nameListCommand(top, "diff", "--cached", "--raw", "-z", "--diff-filter=ACMRT")
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git diff --cached --raw: %w", err)
	}

	return parseDiffRawBlobPaths(out), nil
}

// parseNULFileList splits a NUL-separated, unquoted path list.
func parseNULFileList(out []byte) []string {
	var files []string
	for _, raw := range strings.Split(string(out), "\x00") {
		if raw == "" {
			continue
		}
		cleaned := filepath.ToSlash(filepath.Clean(raw))
		if cleaned == "." || cleaned == "" {
			continue
		}
		files = append(files, cleaned)
	}
	return files
}

// parseDiffRawBlobPaths extracts destination file paths from `git diff --raw -z`
// output, excluding gitlinks (mode 160000). For renames/copies the destination
// (new) path is returned.
func parseDiffRawBlobPaths(out []byte) []string {
	var files []string
	parts := strings.Split(string(out), "\x00")
	for i := 0; i < len(parts); {
		meta := parts[i]
		i++
		if meta == "" {
			continue
		}
		fields := strings.Fields(meta)
		if len(fields) < 5 {
			continue
		}
		newMode := fields[1]
		status := fields[len(fields)-1]
		if strings.HasPrefix(status, "R") || strings.HasPrefix(status, "C") {
			if i+1 >= len(parts) {
				break
			}
			_ = parts[i] // old path
			i++
			path := parts[i]
			i++
			if newMode == "160000" {
				continue
			}
			cleaned := filepath.ToSlash(filepath.Clean(path))
			if cleaned == "." || cleaned == "" {
				continue
			}
			files = append(files, cleaned)
			continue
		}
		if i >= len(parts) {
			break
		}
		path := parts[i]
		i++
		if newMode == "160000" {
			continue
		}
		cleaned := filepath.ToSlash(filepath.Clean(path))
		if cleaned == "." || cleaned == "" {
			continue
		}
		files = append(files, cleaned)
	}
	return files
}

// GetIndexContent returns the staged content of the named path from the git
// index. This is what a pre-commit scan must read: the working tree may hold
// edits that are not part of the commit.
func GetIndexContent(root, path string) ([]byte, error) {
	return GetFileContent(root, path, "")
}

// GetFileContent returns the content of path as recorded at rev, where rev is
// "" for the index (":path"), "HEAD", or a branch/tag. Used by diff/staged
// scans so they examine exactly what would be committed instead of whatever
// sits in the working tree.
func GetFileContent(root, path, rev string) ([]byte, error) {
	top := TopLevel(root)
	if top == "" {
		return nil, fmt.Errorf("not a git repository: %s", root)
	}
	p := filepath.ToSlash(filepath.Clean(filepath.FromSlash(path)))
	if p == "" || p == "." || filepath.IsAbs(path) ||
		p == ".." || strings.HasPrefix(p, "../") {
		return nil, fmt.Errorf("refusing index path outside the repository: %q", path)
	}
	show := rev + ":" + p
	cmd := gitCmd(top, "show", show)
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git show %s: %w", show, err)
	}
	return out, nil
}

// IsGitRepo checks if a path is a git repository
func IsGitRepo(path string) bool {
	cmd := exec.Command("git", "rev-parse", "--git-dir") //nolint:gosec // fixed arguments
	cmd.Dir = path
	return cmd.Run() == nil
}

// ReadFileLines reads a file and returns its lines.
//
// The path comes from a git-tracked file name. It is read rather than executed,
// and the scan is already operating inside the tree the user pointed it at.
func ReadFileLines(path string) ([]string, error) {
	data, err := os.ReadFile(path) //nolint:gosec // git-tracked path inside the scan tree
	if err != nil {
		return nil, err
	}
	content := string(data)
	if len(content) == 0 {
		return nil, nil
	}
	content = strings.ReplaceAll(content, "\r\n", "\n")
	lines := strings.Split(strings.TrimRight(content, "\n"), "\n")
	return lines, nil
}
