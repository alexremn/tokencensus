// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/alexremn/tokencensus/internal/finding"
)

// maxIndexPath is the longest file name accepted in a git index.
const maxIndexPath = 4096

// workTree is a git work tree that holds files with findings.
type workTree struct {
	dir     string
	files   map[string]bool // path in the tree -> is in the index
	unknown bool            // the index could not be read to its end
}

// setGitStates fills in the git state of every finding. git is not run: each
// index is read once, for all files of its tree.
func setGitStates(found []located) {
	byDir := map[string]*workTree{}
	for _, f := range found {
		if tree := workTreeOf(filepath.Dir(f.file), byDir); tree != nil {
			tree.files[tree.name(f.file)] = false
		}
	}
	done := map[*workTree]bool{nil: true}
	for _, tree := range byDir {
		if !done[tree] {
			done[tree] = true
			tree.unknown = !tree.readIndex()
		}
	}
	for i := range found {
		found[i].Git = byDir[filepath.Dir(found[i].file)].state(found[i].file)
	}
}

// workTreeOf returns the tree around dir, or nil, and remembers the answer for
// every directory on the way up.
func workTreeOf(dir string, byDir map[string]*workTree) *workTree {
	if tree, ok := byDir[dir]; ok {
		return tree
	}
	var tree *workTree
	if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
		tree = &workTree{dir: dir, files: map[string]bool{}}
	} else if parent := filepath.Dir(dir); parent != dir {
		tree = workTreeOf(parent, byDir)
	}
	byDir[dir] = tree
	return tree
}

// name returns the path of a file as the index writes it.
func (t *workTree) name(file string) string {
	rel, err := filepath.Rel(t.dir, file)
	if err != nil {
		return ""
	}
	return filepath.ToSlash(rel)
}

func (t *workTree) state(file string) finding.Git {
	switch {
	case t == nil:
		return finding.GitNone
	case t.files[t.name(file)]:
		return finding.GitTracked
	case t.unknown:
		return finding.GitUnknown
	}
	return finding.GitUntracked
}

var sha256Objects = regexp.MustCompile(`(?i)objectformat\s*=\s*"?sha256`)

// readIndex marks the files that are in the index. It reports false when it
// could not look at every entry.
func (t *workTree) readIndex() bool {
	gitDir := filepath.Join(t.dir, ".git")
	if info, err := os.Stat(gitDir); err != nil {
		return false
	} else if !info.IsDir() { // a linked work tree or a submodule
		target, ok := strings.CutPrefix(readPointer(gitDir), "gitdir: ")
		if !ok {
			return false
		}
		gitDir = resolve(t.dir, target)
	}

	common := gitDir
	if pointer := readPointer(filepath.Join(gitDir, "commondir")); pointer != "" {
		common = resolve(gitDir, pointer)
	}
	config, err := readSmall(filepath.Join(common, "config"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) || sha256Objects.Match(config) {
		return false
	}
	entries, err := os.ReadDir(gitDir)
	if err != nil {
		return false
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "sharedindex.") { // a split index lists only a part
			return false
		}
	}

	f, _, err := openRegular(host{}, filepath.Join(gitDir, "index"))
	if errors.Is(err, fs.ErrNotExist) {
		return true // a new repository: nothing is tracked
	}
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	return t.readEntries(bufio.NewReader(f))
}

// readEntries reads an index of version 2, 3 or 4 with SHA-1 object ids:
// https://git-scm.com/docs/index-format.
func (t *workTree) readEntries(r *bufio.Reader) bool {
	var header [12]byte
	if _, err := io.ReadFull(r, header[:]); err != nil || string(header[:4]) != "DIRC" {
		return false
	}
	version, count := binary.BigEndian.Uint32(header[4:]), binary.BigEndian.Uint32(header[8:])
	if version < 2 || version > 4 {
		return false
	}
	var name []byte
	var fixed [62]byte // ten 32-bit stat fields, a 20-byte object id and 16 bits of flags
	for range count {
		if _, err := io.ReadFull(r, fixed[:]); err != nil {
			return false
		}
		size := len(fixed)
		var extended [2]byte // more flags
		if version >= 3 && fixed[60]&0x40 != 0 {
			if _, err := io.ReadFull(r, extended[:]); err != nil {
				return false
			}
			size += len(extended)
		}
		intentToAdd := extended[0]&0x20 != 0 // "git add -N": the name without the content
		if version == 4 {                    // the name shares a prefix with the one before
			strip, ok := readOffset(r)
			if !ok || strip > len(name) {
				return false
			}
			name = name[:len(name)-strip]
		} else {
			name = name[:0]
		}
		for {
			c, err := r.ReadByte()
			if err != nil || len(name) > maxIndexPath {
				return false
			}
			if c == 0 {
				break
			}
			name = append(name, c)
		}
		if version < 4 { // one NUL was read; the entry is filled up to a multiple of 8
			if _, err := r.Discard(7 - (size+len(name))%8); err != nil {
				return false
			}
		}
		if _, wanted := t.files[string(name)]; wanted && !intentToAdd {
			t.files[string(name)] = true
		}
	}
	return true
}

// readOffset reads a number in the variable-width encoding of pack offsets.
func readOffset(r *bufio.Reader) (int, bool) {
	value := 0
	for {
		c, err := r.ReadByte()
		if err != nil || value > maxIndexPath {
			return 0, false
		}
		value += int(c & 0x7f)
		if c&0x80 == 0 {
			return value, true
		}
		value = (value + 1) << 7
	}
}

// readPointer returns the one line of a file that names another path.
func readPointer(path string) string {
	data, err := readSmall(path)
	if err != nil {
		return ""
	}
	return string(bytes.TrimSpace(data))
}

func readSmall(path string) ([]byte, error) {
	f, _, err := openRegular(host{}, path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(io.LimitReader(f, maxFileSize))
}

func resolve(dir, path string) string {
	if filepath.IsAbs(path) {
		return path
	}
	return filepath.Join(dir, path)
}
