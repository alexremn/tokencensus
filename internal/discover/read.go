// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/alexremn/tokencensus/internal/finding"
)

const (
	maxFileSize    = 8 << 20 // ~/.claude.json reaches megabytes; nothing legitimate is larger
	maxConfigFiles = 64      // config files read in one tool directory
	maxWalkEntries = 200_000
)

// permKnown is false where Go makes up the mode bits.
const permKnown = runtime.GOOS != "windows"

var (
	errNotRegular = errors.New("not a regular file")
	errOutside    = errors.New("leads out of the repository")
)

// opener is what reading needs of the file system. An *os.Root is one.
type opener interface {
	Stat(name string) (os.FileInfo, error)
	Open(name string) (*os.File, error)
}

// host opens any path of the machine.
type host struct{}

func (host) Stat(path string) (os.FileInfo, error) { return os.Stat(path) }
func (host) Open(path string) (*os.File, error) {
	return os.Open(path) //nolint:gosec // reading user-chosen files is the purpose
}

// openRegular opens a regular file for reading. Anything else, after following
// symlinks, is never opened: opening a named pipe would block.
func openRegular(o opener, path string) (*os.File, os.FileInfo, error) {
	info, err := o.Stat(path)
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, info, errNotRegular
	}
	f, err := o.Open(path)
	if err != nil {
		return nil, nil, err
	}
	if info, err = f.Stat(); err == nil && !info.Mode().IsRegular() {
		err = errNotRegular
	}
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	return f, info, nil
}

// skipReason says why a path that failed with err was not inspected, or "" when
// it does not exist. The error itself is dropped.
func skipReason(err error) finding.SkipReason {
	switch {
	case err == nil, errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ENOTDIR):
		return ""
	case errors.Is(err, errNotRegular):
		return finding.SkipNotRegular
	case errors.Is(err, errOutside):
		return finding.SkipSymlink
	case errors.Is(err, fs.ErrPermission):
		return finding.SkipPermission
	}
	return finding.SkipRead
}

// readFile returns the content of a file of at most maxFileSize bytes, with "\n"
// as the only line end, and its metadata. There is no data when the file is missing, empty or was read before,
// and a reason when it exists but was not read.
func (s *source) readFile(rel string) ([]byte, *visit, finding.SkipReason) {
	f, info, err := s.openFile(rel)
	if err != nil {
		return nil, nil, skipReason(err)
	}
	defer func() { _ = f.Close() }()
	v, isFirst := s.visitOf(info)
	if !isFirst {
		// A repository lists what it holds, also when the home directory did.
		if v.reason == "" || v.scope == finding.ScopeRepo || s.scope == finding.ScopeHome {
			return nil, v, ""
		}
		v.scope = s.scope
		return nil, v, v.reason
	}
	data, err := io.ReadAll(io.LimitReader(f, maxFileSize+1))
	if err != nil {
		return nil, v, skipReason(err)
	}
	if len(data) > maxFileSize {
		v.reason = finding.SkipTooLarge
		return nil, v, v.reason
	}
	if bytes.IndexByte(data, 0) >= 0 {
		// UTF-16, as PowerShell writes it: without the zero bytes, its ASCII part is left.
		data = bytes.ReplaceAll(data, []byte{0}, nil)
		data = bytes.TrimPrefix(bytes.TrimPrefix(data, []byte("\xff\xfe")), []byte("\xfe\xff"))
	}
	data = bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
	data = bytes.ReplaceAll(data, []byte("\r"), []byte("\n"))
	return bytes.TrimPrefix(data, []byte("\ufeff")), v, ""
}

// fileKey narrows the files that os.SameFile has to compare.
type fileKey struct {
	size    int64
	modTime time.Time
}

// visit is a file that was read, so that a link and its target count once.
type visit struct {
	info   os.FileInfo
	scope  finding.Scope
	reason finding.SkipReason // why it was not inspected, or not fully
}

func (s *source) visitOf(info os.FileInfo) (v *visit, isFirst bool) {
	key := fileKey{info.Size(), info.ModTime()}
	for _, other := range s.seen[key] {
		if os.SameFile(info, other.info) {
			return other, false
		}
	}
	v = &visit{info: info, scope: s.scope}
	s.seen[key] = append(s.seen[key], v)
	return v, true
}

// realPath resolves symlinks, or returns path when that fails.
func realPath(path string) string {
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		return resolved
	}
	return path
}

// isLinked reports whether a path in a repository is a symbolic link or passes
// through one below the root.
func (r root) isLinked(rel string) bool {
	if r.scope != finding.ScopeRepo || rel == "." {
		return false
	}
	linked, known := r.links[rel]
	if !known {
		linked = r.isLinked(filepath.Dir(rel))
		if !linked {
			info, err := os.Lstat(filepath.Join(r.dir, rel))
			linked = err == nil && info.Mode()&fs.ModeSymlink != 0
		}
		r.links[rel] = linked
	}
	return linked
}

// openFile opens a file under the root. A checkout is the work of whoever wrote
// it, and a link in it can lead to files that the user did not name. So a link
// is followed by os.Root, which does not look at anything outside.
func (r root) openFile(rel string) (*os.File, os.FileInfo, error) {
	if !r.isLinked(rel) {
		return openRegular(host{}, filepath.Join(r.dir, rel))
	}
	f, info, err := openRegular(r.inside, rel)
	if info != nil && info.IsDir() {
		return nil, nil, fs.ErrNotExist // the walk saw its files, if they have a name to be read by
	}
	return f, info, insideError(err)
}

// insideError names the one error of an os.Root that the operating system did
// not make. The package does not export it.
func insideError(err error) error {
	if err == nil || errors.Is(err, errNotRegular) || errors.As(err, new(syscall.Errno)) {
		return err
	}
	return errOutside
}

// readDir returns the entries of a directory under the root.
func (r root) readDir(rel string) ([]fs.DirEntry, error) {
	if !r.isLinked(rel) {
		return os.ReadDir(filepath.Join(r.dir, rel))
	}
	info, err := r.inside.Stat(rel)
	if err != nil {
		return nil, insideError(err)
	}
	if !info.IsDir() { // opening a named pipe would block
		return nil, syscall.ENOTDIR
	}
	entries, err := fs.ReadDir(r.inside.FS(), filepath.ToSlash(rel))
	return entries, insideError(err)
}

// list returns the names in a directory, sorted. A missing one has none.
func (s *source) list(rel string) []string {
	if s.isLinked(rel) && !s.linksOnly {
		return nil
	}
	entries, err := s.readDir(rel)
	if reason := skipReason(err); reason != "" {
		s.skip(rel, reason)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

// configFiles returns the config files directly inside a directory, at most
// maxConfigFiles. This tolerates new file names without reading transcripts.
func (s *source) configFiles(dir string) []string {
	var files []string
	for _, name := range s.list(dir) {
		if !hasAnySuffix(name, ".env", ".json", ".jsonc", ".yaml", ".yml", ".toml") {
			continue
		}
		rel := filepath.Join(dir, name)
		if info, err := os.Stat(filepath.Join(s.dir, rel)); err == nil && info.IsDir() {
			continue
		}
		if len(files) == maxConfigFiles {
			s.skip(dir, finding.SkipWalkLimit)
			break
		}
		files = append(files, rel)
	}
	return files
}

var skippedDirs = map[string]bool{
	".git": true, "node_modules": true, "vendor": true, ".venv": true, "venv": true, "__pycache__": true,
	".tox": true, ".terraform": true, ".terragrunt-cache": true, "target": true, "dist": true, "build": true,
	".next": true, ".nuxt": true, ".cache": true, ".gradle": true,
}

// walkRepo returns the files below a repository root that a scanner reads at
// any depth. It does not follow links.
func (s *source) walkRepo() []string {
	var files []string
	entries, limited := 0, false
	_ = filepath.WalkDir(s.dir, func(path string, entry fs.DirEntry, err error) error {
		rel, relErr := filepath.Rel(s.dir, path)
		if relErr != nil {
			return nil
		}
		if err != nil { // a directory that cannot be listed; the walk goes on elsewhere
			if reason := skipReason(err); reason != "" {
				s.skip(rel, reason)
			}
			return nil
		}
		if rel == "." {
			return nil
		}
		if entries++; entries > maxWalkEntries {
			limited = true
			return fs.SkipAll
		}
		switch {
		case entry.IsDir():
			if skippedDirs[entry.Name()] {
				return fs.SkipDir
			}
		case isWalkedFile(path):
			files = append(files, rel)
		default: // can be a link to a directory, which the walk does not follow
			for _, name := range projectFiles[entry.Name()] {
				files = append(files, filepath.Join(rel, name))
			}
		}
		return nil
	})
	if limited {
		s.skip(".", finding.SkipWalkLimit)
	}
	return files
}

// isWalkedFile matches by name only, so that a pipe with the name of a credential
// file is reported as not inspected.
func isWalkedFile(path string) bool {
	name := filepath.Base(path)
	return isDotenv(name) || name == ".mcp.json" || name == ".npmrc" || isProjectFile(path)
}

// projectFiles are the files that a tool reads in its directory in a project.
var projectFiles = map[string][]string{
	".claude": {"settings.json", "settings.local.json"},
	".codex":  {"config.toml"},
	".cursor": {"mcp.json"},
	".gemini": {"settings.json"},
	".vscode": {"mcp.json"},
}

func isProjectFile(path string) bool {
	return slices.Contains(projectFiles[filepath.Base(filepath.Dir(path))], filepath.Base(path))
}

func isDotenv(name string) bool {
	return name == ".env" || name == ".envrc" || strings.HasPrefix(name, ".env.")
}
