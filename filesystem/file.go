package filesystem

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"

	"github.com/zeebo/blake3"
)

type symlinkState int

const (
	symlinkOK symlinkState = iota
	symlinkUnreadable
	symlinkUnsafe
	symlinkBroken
	// symlinkIsDir marks a symlink that resolves to a directory. It has no
	// content of its own; without this the target's directory size was
	// adopted as the file size and a later read failed with EISDIR.
	symlinkIsDir
)

type File struct {
	Path string
	// OriginalPath is the unadorned path used for rules when Path is a history display label.
	OriginalPath string
	// UnattributedObject identifies local Git blobs without a known file path.
	UnattributedObject bool
	// WithholdEvidence prevents raw content from being attached to findings.
	WithholdEvidence bool
	Content          []byte
	Size             int64
	Mode             os.FileMode
	IsSymlink        bool
	SymlinkTarget    string
	IsBinary         bool
	Hash             string
	// MaxContentBytes bounds how much content will be loaded. Zero means
	// unlimited. Exceeding it is reported as an error, never as a silent
	// truncation: a partly-scanned file is a false negative, and producing
	// false negatives is the one failure this tool must not have.
	MaxContentBytes int64
	// FindingBudget caps how many findings detectors may emit for this
	// file. The engine sets it from the global remaining budget, which is what
	// keeps one pathological file from producing hundreds of thousands of
	// findings before the global cap is ever consulted. It lives on File
	// because File is the per-scan unit every detector already receives, so the
	// budget is race-free without mutating shared detector state.
	//
	// The budget is live only once armed. A zero-valued File has no budget and
	// emits without limit, so a struct literal stays usable; once armed, zero
	// means zero findings remain and must deny. Deriving "unlimited" from the
	// numeric value instead (the earlier `FindingBudget <= 0`) meant the
	// decrement landed on the value that read as unlimited: ClaimFinding never
	// denied, FindingBudgetHit could never become true, and the whole
	// mechanism was dead code.
	FindingBudget    int
	FindingBudgetHit bool
	budgetArmed      bool
	// Lazy loading support
	contentLoaded bool
	contentErr    error
	contentMu     sync.Mutex
	lowered       []byte
	lineIdx       *LineIndex
	symlinkState  symlinkState
	// example memoises which lines of a documentation file are example
	// context. See example.go; built at most once, and never for a
	// non-documentation file.
	example exampleState
	// Root is the scan root this file was admitted under. It is retained so the
	// containment check on a symlink target can be repeated immediately before
	// the read (see readSymlinkBounded), and so detectors that need to match
	// repository-relative paths — imported gitleaks allowlists — can derive
	// them. Empty means "no root".
	Root string
	root string
	// loader, when set, produces content from somewhere other than disk
	// (e.g. git blobs). It runs at most once, under contentMu.
	loader func() ([]byte, error)
}

// ErrTooLarge is returned when content exceeds a File's MaxContentBytes.
var ErrTooLarge = errors.New("content exceeds the configured size ceiling")

// FindingBudgetUnlimited is the FindingBudget value meaning "no limit".
const FindingBudgetUnlimited = -1

// isSafePath reports whether path resolves inside root.
//
// Both sides are canonicalised before comparing. Comparing an unresolved
// candidate against a resolved root (or the reverse) rejects files that are
// genuinely inside the scan root whenever the root was reached through a
// symlink — /tmp and /var on macOS, a symlinked workspace directory, a nix
// store path — which silently disabled every symlink inside such a tree.
func isSafePath(path, root string) bool {
	// Relative paths are interpreted relative to the scan root.
	if !filepath.IsAbs(path) {
		path = filepath.Join(root, path)
	}

	absRoot, err := canonicalize(root)
	if err != nil {
		return false
	}
	absPath, err := canonicalize(path)
	if err != nil {
		return false
	}

	rel, err := filepath.Rel(absRoot, absPath)
	if err != nil {
		return false
	}
	// rel == ".." escapes; rel == "..foo" is an ordinary in-root name.
	// A bare HasPrefix(rel, "..") test rejects the latter too, which is how a
	// file literally named "..env" came to be reported as outside the root.
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

// canonicalize returns the absolute, symlink-resolved form of path.
//
// A path that does not exist — the normal case for a broken symlink, and also
// for the not-yet-created entries a hostile tree may contain — cannot be
// resolved directly. Resolving only the deepest existing ancestor and
// re-attaching the remainder keeps the comparison symmetric; falling straight
// back to the lexical form made an unresolved candidate look like it had
// escaped a resolved root.
func canonicalize(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	if resolved, rErr := filepath.EvalSymlinks(abs); rErr == nil {
		return resolved, nil
	}
	dir, tail := abs, ""
	for range 256 { // bounded: a path this deep is pathological
		parent := filepath.Dir(dir)
		if parent == dir {
			return abs, nil
		}
		tail = filepath.Join(filepath.Base(dir), tail)
		dir = parent
		if resolved, rErr := filepath.EvalSymlinks(dir); rErr == nil {
			return filepath.Join(resolved, tail), nil
		}
	}
	return abs, nil
}

func NewFile(path string) (*File, error) {
	return NewFileWithRoot(path, "")
}

// NewFileWithRoot creates a new File with path traversal protection relative to root
func NewFileWithRoot(path, root string) (*File, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	return newFileFromInfo(path, info.Mode(), info.Size(), root)
}

// newFileFromDirEntry builds a File from a directory entry already provided
// by the walker, avoiding a redundant lstat syscall per file. d.Info() is
// satisfied from the directory read on most platforms.
func newFileFromDirEntry(path string, d os.DirEntry, root string) (*File, error) {
	info, err := d.Info()
	if err != nil {
		return nil, err
	}
	return newFileFromInfo(path, d.Type(), info.Size(), root)
}

func newFileFromInfo(path string, mode os.FileMode, size int64, root string) (*File, error) {
	f := &File{
		Path: path,
		Size: size,
		Mode: mode,
		Root: root,
		root: root,
	}

	if mode&os.ModeSymlink != 0 {
		f.IsSymlink = true
		target, err := os.Readlink(path)
		if err != nil {
			f.symlinkState = symlinkUnreadable
			f.SymlinkTarget = "(unreadable)"
			return f, nil
		}

		// Lexical resolution, kept only for display.
		absTarget := target
		if !filepath.IsAbs(target) {
			absTarget = filepath.Join(filepath.Dir(path), target)
		}
		f.SymlinkTarget = filepath.Clean(absTarget)

		// Resolve the WHOLE chain in the kernel and validate the resolved
		// target, not the first hop. Validating only
		// filepath.Join(dir(path), target) is a lexical check that any
		// two-symlink chain defeats: `a -> b` passes (b is inside the root)
		// and `b -> /etc/shadow` escapes on the second hop, which os.Open
		// then follows. EvalSymlinks also reports ELOOP for cycles, which
		// os.IsNotExist does not.
		resolved, err := filepath.EvalSymlinks(path)
		if err != nil {
			switch {
			case errors.Is(err, syscall.ELOOP):
				f.symlinkState = symlinkBroken
				f.SymlinkTarget += " (loop)"
			case errors.Is(err, fs.ErrNotExist):
				f.symlinkState = symlinkBroken
				f.SymlinkTarget += " (broken)"
			default:
				f.symlinkState = symlinkUnreadable
				f.SymlinkTarget += " (unresolvable: " + err.Error() + ")"
			}
			return f, nil
		}

		if root != "" && !isSafePath(resolved, root) {
			// Symlink points outside root - mark as unsafe
			f.symlinkState = symlinkUnsafe
			f.SymlinkTarget = "(unsafe: outside scan root)"
			return f, nil
		}

		info, err := os.Stat(resolved)
		if err != nil {
			f.symlinkState = symlinkBroken
			f.SymlinkTarget += " (broken)"
			return f, nil
		}
		if info.IsDir() {
			// A symlink to a directory carries no content of its own.
			// Adopting the directory's size made every later read fail with
			// EISDIR and be counted as an unreadable file.
			f.symlinkState = symlinkIsDir
			f.Size = 0
			f.SymlinkTarget = resolved + " (directory)"
			return f, nil
		}
		f.SymlinkTarget = resolved
		// Stat the resolved target to get the real file size; Lstat on
		// the symlink itself returns the length of the target path string.
		f.Size = info.Size()
	}

	// Don't load content by default - use lazy loading via GetContent().
	return f, nil
}

// GetContent returns the file content, loading it lazily if not already loaded.
// Named GetContent (not Content) because File already has a Content field.
func (f *File) GetContent() ([]byte, error) {
	f.contentMu.Lock()
	defer f.contentMu.Unlock()
	return f.contentLocked()
}

// UseLoader replaces the on-disk content source with loader (used to serve
// staged index blobs instead of the working tree). The loader runs lazily, at
// most once, when a detector first requests content.
func (f *File) UseLoader(loader func() ([]byte, error)) {
	f.contentMu.Lock()
	defer f.contentMu.Unlock()
	f.loader = loader
	f.Content = nil
	f.contentErr = nil
	f.contentLoaded = false
	f.Hash = ""
	f.lowered = nil
	f.lineIdx = nil
}

// NewBlobFile creates a File whose content is produced by loader rather than
// read from disk — used for git history blobs. The loader runs lazily, at
// most once, when a detector first requests content.
func NewBlobFile(path string, size int64, loader func() ([]byte, error)) *File {
	return &File{Path: path, Size: size, Mode: 0100644, loader: loader}
}

func (f *File) contentLocked() ([]byte, error) {
	if f.contentLoaded {
		return f.Content, f.contentErr
	}

	// Pre-populated content (tests, decoded buffers) — skip disk read.
	if f.Content != nil {
		f.contentLoaded = true
		return f.Content, nil
	}

	if f.loader != nil {
		data, err := f.loader()
		if err == nil && f.MaxContentBytes > 0 && int64(len(data)) > f.MaxContentBytes {
			err = fmt.Errorf("%w: %d bytes over a %d byte ceiling", ErrTooLarge, int64(len(data))-f.MaxContentBytes, f.MaxContentBytes)
		}
		f.Content = data
		f.contentErr = err
		f.contentLoaded = true
		if err != nil {
			return nil, err
		}
		// Git blobs arrive already-decoded bytes, but a blob committed from a
		// UTF-16 file is still UTF-16.
		if f.Content = decodeUTF16(data); true {
			f.IsBinary = IsBinary(f.Content)
		}
		return f.Content, nil
	}

	// Unsafe/broken/unreadable symlinks: no content.
	if f.IsSymlink && f.symlinkState != symlinkOK {
		f.Content = []byte{}
		f.contentLoaded = true
		return f.Content, nil
	}

	data, err := f.readBounded()
	if err != nil {
		f.contentErr = err
		f.contentLoaded = true
		return nil, err
	}
	f.Content = data
	f.contentLoaded = true

	f.IsBinary = IsBinary(data)

	return f.Content, nil
}

// readBounded loads the file, refusing anything past MaxContentBytes.
//
// The walker's size check is not sufficient on its own: a file can grow
// between the directory read and this read, so the ceiling is re-enforced
// here against the bytes actually delivered. Reading one byte past the limit
// detects overflow without buffering the whole oversized file.
func (f *File) readBounded() ([]byte, error) {
	if f.IsSymlink {
		data, err := f.readSymlinkBounded()
		if err != nil {
			return nil, err
		}
		return decodeUTF16(data), nil
	}
	data, err := readFileBounded(f.Path, f.MaxContentBytes)
	if err != nil {
		return nil, err
	}
	return decodeUTF16(data), nil
}

// decodeUTF16 transcodes UTF-16 content to UTF-8 so the detectors see the text
// it actually holds.
//
// Classifying UTF-16 as non-binary is not sufficient on its own: every rule is
// a byte pattern, and "AWS_SECRET_ACCESS_KEY=wJal…" encoded as UTF-16LE shares
// no substring with its UTF-8 form. Detection and classification have to be
// fixed together or the file is still missed.
func decodeUTF16(data []byte) []byte {
	enc, hasBOM := HasBOM(data)
	if !hasBOM && !decodesAsUTF16(data) {
		return data
	}
	body := data
	bigEndian := enc == "utf-16-be"
	if hasBOM {
		if enc == "utf-16-le" {
			body = data[2:]
		} else {
			body = data[2:]
		}
	}
	if len(body) < 2 {
		return data
	}
	// Drop a trailing odd byte rather than refusing the file.
	usable := len(body) - len(body)%2
	out := make([]byte, 0, usable)
	for i := 0; i < usable; i += 2 {
		var u uint16
		if bigEndian {
			u = uint16(body[i])<<8 | uint16(body[i+1])
		} else {
			u = uint16(body[i+1])<<8 | uint16(body[i])
		}
		switch {
		case u == 0xFEFF:
			// Byte-order mark in the middle of the content; skip.
		case u < 0x80:
			out = append(out, uint8(u))
		case u < 0x800:
			// Each operand is masked or bounded by the branch above, so every
			// conversion is provably in range.
			out = append(out,
				uint8(0xC0|(u>>6)&0x1F), //nolint:gosec // u < 0x800 ⇒ u>>6 < 0x20
				uint8(0x80|u&0x3F))      //nolint:gosec // masked with 0x3F
		default:
			out = append(out,
				uint8(0xE0|(u>>12)&0x0F), //nolint:gosec // u>>12 <= 0x0F
				uint8(0x80|(u>>6)&0x3F),  //nolint:gosec // masked with 0x3F
				uint8(0x80|u&0x3F))       //nolint:gosec // masked with 0x3F
		}
	}
	if len(out) == 0 {
		return data
	}
	return out
}

// readSymlinkBounded re-validates the resolved target immediately before
// opening it. newFileFromInfo resolved and checked the chain at directory-read
// time; between then and here a hostile checkout could repoint the link, which
// would turn a validated in-root target into an arbitrary read. Resolving
// again and reading through the resolved path removes that window.
func (f *File) readSymlinkBounded() ([]byte, error) {
	resolved, err := filepath.EvalSymlinks(f.Path)
	if err != nil {
		return nil, fmt.Errorf("re-resolve symlink %s: %w", f.Path, err)
	}
	if f.root != "" && !isSafePath(resolved, f.root) {
		return nil, fmt.Errorf("symlink %s now resolves outside the scan root (%s)", f.Path, resolved)
	}
	return readFileBounded(resolved, f.MaxContentBytes)
}

// readFileBounded is the shared bounded-read body, keyed on an already-resolved
// path so symlink targets cannot be re-interpreted mid-read.
func readFileBounded(path string, max int64) ([]byte, error) {
	if max <= 0 {
		return os.ReadFile(path) //nolint:gosec // path is a resolved member of the scan tree
	}
	fh, err := os.Open(path) //nolint:gosec // path is a resolved member of the scan tree
	if err != nil {
		return nil, err
	}
	defer fh.Close() //nolint:errcheck // read-only handle

	data, err := io.ReadAll(io.LimitReader(fh, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("%w: limit %d bytes", ErrTooLarge, max)
	}
	return data, nil
}

// ClaimFinding reserves one unit of the file's finding budget and reports
// whether a detector may emit another finding. Once the budget is spent it
// returns false forever, so a detector can simply stop.
func (f *File) ClaimFinding() bool {
	if !f.budgetArmed {
		return true
	}
	if f.FindingBudgetHit || f.FindingBudget <= 0 {
		f.FindingBudgetHit = true
		return false
	}
	f.FindingBudget--
	return true
}

// SetFindingBudget arms the budget for this file. A negative value, including
// FindingBudgetUnlimited, disarms it.
func (f *File) SetFindingBudget(n int) {
	if n < 0 {
		f.FindingBudget = 0
		f.FindingBudgetHit = false
		f.budgetArmed = false
		return
	}
	f.FindingBudget = n
	f.FindingBudgetHit = false
	f.budgetArmed = true
}

// MatchPath returns the path used for filename-sensitive detection.
func (f *File) MatchPath() string {
	if f.OriginalPath != "" {
		return f.OriginalPath
	}
	return f.Path
}

// RelPath returns the file's path relative to the scan root, using forward
// slashes, or the base name when the file is not under the root.
//
// Gitleaks allowlist `paths` entries are regexes matched against repository-
// relative paths. Matching them against the absolute path meant every anchored
// entry (`^docs/`, `^vendor/`) could never match, so an imported allowlist was
// silently inert and produced false positives the user believed were
// suppressed.
func (f *File) RelPath() string {
	if f.OriginalPath != "" {
		return filepath.ToSlash(f.OriginalPath)
	}
	if f.Root == "" {
		// No root: a relative path is already the label a rule author would
		// write an anchored regex against, so it is kept as-is.
		if !filepath.IsAbs(f.Path) {
			return filepath.ToSlash(filepath.Clean(f.Path))
		}
		return filepath.ToSlash(filepath.Base(f.Path))
	}
	if rel, err := filepath.Rel(f.Root, f.Path); err == nil && rel != "" &&
		rel != "." && !strings.HasPrefix(rel, "..") {
		return filepath.ToSlash(rel)
	}
	return filepath.ToSlash(filepath.Base(f.Path))
}

// InheritFindingBudget copies whatever budget src currently has onto f, so a
// synthetic file standing in for another (the base64 detector scans a decoded
// payload in place of the real file) cannot outrun the real file's allowance.
func (f *File) InheritFindingBudget(src *File) {
	f.FindingBudget = src.FindingBudget
	f.FindingBudgetHit = false
	f.budgetArmed = src.budgetArmed
}

// RemainingFindingBudget reports how much of the file's finding budget is
// unspent. An unarmed budget reports 0.
func (f *File) RemainingFindingBudget() int {
	if !f.budgetArmed {
		return 0
	}
	return f.FindingBudget
}

// Release drops the cached content and every view derived from it, so a file
// that has finished scanning stops holding memory. The File stays usable:
// content is re-read on demand.
//
// LineIndex must be cleared alongside Content because it retains a reference
// to the same backing array — nil'ing Content alone would keep every byte of
// the file alive.
func (f *File) Release() {
	f.contentMu.Lock()
	defer f.contentMu.Unlock()
	f.Content = nil
	f.lowered = nil
	f.lineIdx = nil
	f.Hash = ""
	f.contentLoaded = false
	f.contentErr = nil
}

// ContentHash returns the BLAKE3 hash of the file content, computing it on
// first use. Hashing is deliberately not part of GetContent: the hash has no
// consumers in the scan pipeline, and hashing every byte of every file was a
// measurable share of scan time.
func (f *File) ContentHash() string {
	f.contentMu.Lock()
	defer f.contentMu.Unlock()
	if f.Hash != "" {
		return f.Hash
	}
	content, err := f.contentLocked()
	if err != nil {
		return ""
	}
	hasher := blake3.New()
	if _, err := hasher.Write(content); err != nil {
		return ""
	}
	f.Hash = hex.EncodeToString(hasher.Sum(nil))
	return f.Hash
}

// LoadContent forces loading of file content (for backward compatibility)
func (f *File) LoadContent() error {
	_, err := f.GetContent()
	return err
}

// LoweredContent returns a case-folded copy of the content, computed once and
// shared by every detector that runs case-insensitive literal pre-checks.
//
// The folding matches Go's regexp `(?i)` semantics (see FoldLower), not plain
// ASCII lowercasing, so that a case-insensitive literal gate stays sound for the
// letters whose Unicode fold orbit escapes ASCII. Returns nil when the content
// cannot be loaded.
func (f *File) LoweredContent() []byte {
	f.contentMu.Lock()
	defer f.contentMu.Unlock()
	if f.lowered == nil {
		content, err := f.contentLocked()
		if err != nil || content == nil {
			return nil
		}
		f.lowered = FoldLower(content)
	}
	return f.lowered
}

// Lines returns the file's line index, built once and shared by all
// detectors for line/column lookups, context blocks, and source lines.
// Returns nil when the content cannot be loaded.
func (f *File) Lines() *LineIndex {
	f.contentMu.Lock()
	defer f.contentMu.Unlock()
	if f.lineIdx == nil {
		content, err := f.contentLocked()
		if err != nil || content == nil {
			return nil
		}
		f.lineIdx = NewLineIndex(content)
	}
	return f.lineIdx
}

func (f *File) IsRegular() bool {
	return f.Mode.IsRegular()
}

func (f *File) IsExecutable() bool {
	return f.Mode&0111 != 0
}
