// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"syscall"

	"github.com/alexremn/tokencensus/internal/discover"
	"github.com/alexremn/tokencensus/internal/finding"
	"github.com/alexremn/tokencensus/internal/render"
)

// exportFile is the file of --keyspan-export, the only one that tokencensus
// writes. It is filled under a temporary name next to the final one, so that
// the rename replaces whatever has that name and never follows a link.
type exportFile struct {
	temporary *os.File
	path      string
}

// createExport prepares the export and fails when path cannot take it. A link
// that a repository brings along must not choose the place of the file. The
// current directory can be a checkout too.
func createExport(path string, repos []discover.Repo) (*exportFile, error) {
	base := filepath.Base(path)
	if base == "." || base == ".." || os.IsPathSeparator(path[len(path)-1]) {
		return nil, exportError(errors.New("the path must end with the name of a file"))
	}
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, exportError(err)
	}
	dir, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil {
		return nil, exportError(err)
	}
	if leavesRepo(filepath.Dir(path), slices.Concat(repos, []discover.Repo{{Dir: "."}})) {
		return nil, exportError(errors.New("the path leaves the current directory or a scanned repository through a link"))
	}
	path = filepath.Join(dir, filepath.Base(path))
	info, err := os.Lstat(path)
	if err == nil && !info.Mode().IsRegular() {
		return nil, exportError(errors.New("the path exists and is not a regular file"))
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, exportError(err)
	}
	temporary, err := os.CreateTemp(dir, ".tokencensus-export-*") // mode 0600
	if err != nil {
		return nil, exportError(err)
	}
	return &exportFile{temporary, path}, nil
}

// write fills the export and gives it its name.
func (x *exportFile) write(r finding.Report) error {
	if err := errors.Join(render.Keyspan(x.temporary, r), x.temporary.Close()); err != nil {
		return exportError(err)
	}
	if err := os.Rename(x.temporary.Name(), x.path); err != nil {
		return exportError(err)
	}
	return nil
}

// discard removes the temporary file. After write it has nothing to do.
func (x *exportFile) discard() {
	_ = x.temporary.Close()
	_ = os.Remove(x.temporary.Name())
}

// exportError says why the export cannot be written. The errors of the os
// package quote the path, so only the operating system's reason is kept.
func exportError(err error) error {
	if errno := syscall.Errno(0); errors.As(err, &errno) {
		err = errno
	}
	return fmt.Errorf("--keyspan-export: cannot write the file: %w", err)
}

// leavesRepo reports whether dir is reached through a repository but is not in it.
func leavesRepo(dir string, repos []discover.Repo) bool {
	for _, repo := range repos {
		root, err := os.Stat(repo.Dir)
		if err != nil || isInside(dir, root) {
			continue
		}
		for up := filepath.Dir(dir); ; up = filepath.Dir(up) {
			if isInside(up, root) {
				return true
			}
			if up == filepath.Dir(up) {
				break
			}
		}
	}
	return false
}

// isInside reports whether dir, after all links, is root or below it. Comparing
// directories and not their names covers links and letter case.
func isInside(dir string, root os.FileInfo) bool {
	dir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return false
	}
	for ; ; dir = filepath.Dir(dir) {
		if info, err := os.Stat(dir); err == nil && os.SameFile(info, root) {
			return true
		}
		if dir == filepath.Dir(dir) {
			return false
		}
	}
}
