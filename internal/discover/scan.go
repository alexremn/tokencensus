// SPDX-License-Identifier: Apache-2.0

// Package discover finds credentials, logins and risky CI and MCP configuration
// in the places where developer tools keep them. It only reads files and never
// hands out a raw value: every value goes through classify.Inspect, every name
// through classify.Label and every path through classify.Clean.
package discover

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/alexremn/tokencensus/internal/classify"
	"github.com/alexremn/tokencensus/internal/finding"
)

// Repo is a repository or runner directory to scan.
type Repo struct {
	Dir   string // absolute directory
	Label string // how the user wrote it, cleaned (forward slashes); prefix of display paths
}

// Options selects what Scan reads.
type Options struct {
	Home      string // absolute home directory; "" skips the home scanners
	Repos     []Repo
	CI        bool // also read workflows, GitLab CI and runner configs
	NoIgnore  bool // do not apply the ignore files of the repositories
	Inspector *classify.Inspector
}

// Result is what one scan found.
type Result struct {
	Roots    []finding.Root
	Findings []finding.Finding // sorted by Path, Line, Key, Rule
	Skipped  []finding.Skip    // sorted by Path, Reason
	Unused   []finding.Place   // entries of ignore files that accept no finding
}

// scan is the state of one run.
type scan struct {
	inspector *classify.Inspector
	found     []located
	skipped   []finding.Skip
	unused    []finding.Place      // entries of ignore files
	seen      map[fileKey][]*visit // files already read
	current   *file                // the file that a scanner reads now
	inRoot    int                  // findings in the root that is being scanned, with those over the limit
	skips     int                  // the same for the paths that were not inspected
	followed  int                  // the same for the links in a repository
}

// A hostile repository must not fill the memory, or the report. The limits for a
// root keep it from using up the share of the others.
const (
	maxFileFindings = 1000
	maxRootFindings = 10_000
	maxRootSkips    = 10_000
	maxRootLinks    = 10_000 // os.Root opens every step of a path, and a link can have thousands
)

// located is a finding and where it is.
type located struct {
	finding.Finding
	file string // after all symlinks
	// As they are in the file, and not cleaned: these must not leave the package.
	rel string // path below the root
	key string
}

// root is the home directory or a repository.
type root struct {
	scope  finding.Scope
	dir    string
	label  string
	files  []string        // names in the home directory, or the files of a repo that the walk selected
	inside *os.Root        // repo scope: opens what links lead to, if that is below dir
	links  map[string]bool // answers of isLinked
}

// source is one scanner at work on one root.
type source struct {
	*scan
	root
	tool      string
	group     finding.Group
	linksOnly bool // the second pass over a repository
}

// Scan runs every registered scanner. It never returns an error: a file that
// cannot be read or parsed is listed in Skipped, with a reason that holds none
// of its content.
func Scan(o Options) Result {
	s := &scan{inspector: o.Inspector, seen: map[fileKey][]*visit{}}
	var res Result
	if o.Home != "" {
		res.Roots = append(res.Roots, s.scanRoot(root{scope: finding.ScopeHome, dir: o.Home, label: "~"}, o))
	}
	for _, r := range o.Repos {
		res.Roots = append(res.Roots, s.scanRoot(root{scope: finding.ScopeRepo, dir: realPath(r.Dir), label: r.Label}, o))
	}
	setGitStates(s.found)
	slices.SortStableFunc(s.found, func(a, b located) int {
		return cmp.Or(cmp.Compare(a.Path, b.Path), cmp.Compare(a.Line, b.Line), cmp.Compare(a.Key, b.Key), cmp.Compare(a.Rule, b.Rule))
	})
	repeats := map[string]int{}
	for _, f := range s.found {
		f.ID = locationID(f.Finding, repeats)
		res.Findings = append(res.Findings, f.Finding)
	}
	slices.SortFunc(s.skipped, func(a, b finding.Skip) int {
		return cmp.Or(cmp.Compare(a.Path, b.Path), cmp.Compare(a.Reason, b.Reason))
	})
	res.Skipped = slices.Compact(s.skipped)
	res.Unused = s.unused
	return res
}

func (s *scan) scanRoot(r root, o Options) finding.Root {
	s.inRoot, s.skips, s.followed = 0, 0, 0
	listed := finding.Root{Scope: r.scope, Label: classify.Clean(r.label)}
	all := source{scan: s, root: r}
	if r.scope == finding.ScopeHome {
		all.files = all.list(".")
		all.run(o.CI)
		return listed
	}
	inside, err := os.OpenRoot(r.dir)
	if err != nil {
		if reason := skipReason(err); reason != "" {
			all.skip(".", reason)
		}
		return listed
	}
	defer func() { _ = inside.Close() }()
	all.inside, all.links = inside, map[string]bool{}
	first := len(s.found)
	all.files = all.walkRepo()
	all.run(o.CI)
	// Links come last: a file that has a reader of its own must be read by that
	// one, not by the reader that the name of a link selects.
	all.linksOnly = true
	all.run(o.CI)
	// Later still, so that a reader that finds more can have the ignore file too.
	all.linksOnly, all.tool, all.group = all.isLinked(IgnoreFile), "tokencensus", finding.GroupLocal
	all.open(IgnoreFile, classify.Hint{PatternOnly: true})
	s.finish()
	if !o.NoIgnore {
		s.unused = append(s.unused, all.accept(all.readIgnores(), s.found[first:])...)
	}
	return listed
}

// run runs the scanners for a root. s is a copy for each.
func (s source) run(ci bool) {
	for _, sc := range registry {
		if sc.scope != "" && sc.scope != s.scope || sc.needsCI && !ci {
			continue
		}
		s.tool, s.group = sc.tool, sc.group
		one := s
		sc.run(&one)
		s.finish()
	}
}

// locationID identifies a finding by its rule, path and key. Repeats, in line
// order, get a number, so that every id in a result is unique.
func locationID(f finding.Finding, repeats map[string]int) string {
	location := f.Rule + "\x00" + f.Path + "\x00" + f.Key
	repeats[location]++
	if n := repeats[location]; n > 1 {
		location += "\x00" + strconv.Itoa(n)
	}
	sum := sha256.Sum256([]byte(location))
	return hex.EncodeToString(sum[:8])
}

// display returns the path shown for a file under the root.
func (r root) display(rel string) string {
	return classify.Clean(path.Join(r.label, filepath.ToSlash(rel)))
}

// skip lists a path that was not inspected. The first one over the limit stands
// for the rest.
func (s *source) skip(rel string, reason finding.SkipReason) {
	s.skipAt(rel, 0, reason)
}

func (s *source) skipAt(rel string, line int, reason finding.SkipReason) {
	if s.skips++; s.skips > maxRootSkips+1 {
		return
	} else if s.skips == maxRootSkips+1 {
		rel, line, reason = ".", 0, finding.SkipFindingLimit
	}
	s.skipped = append(s.skipped, finding.Skip{Path: s.display(rel), Line: line, Reason: reason, Scope: s.scope})
}

// file is one file that was read, and what its place says about its values.
type file struct {
	*source
	rel     string // path below the root
	shown   string // path as shown, once there is a finding
	real    string // after all symlinks
	count   int    // findings, with those over the limit
	perm    uint32
	modTime time.Time
	data    []byte
	hint    classify.Hint
	refine  func(*place, *classify.Hint) // adds what a place in this kind of file says; can be nil
	visit   *visit
	seenWords
}

// open reads a file under the root. It returns nil when there is nothing to
// inspect: the file is missing, empty, was read before, is for the other pass,
// or is now in Skipped.
func (s *source) open(rel string, hint classify.Hint) *file {
	if s.isLinked(rel) != s.linksOnly {
		return nil
	}
	if s.linksOnly {
		if s.followed++; s.followed > maxRootLinks {
			if s.followed == maxRootLinks+1 {
				s.skip(".", finding.SkipFindingLimit)
			}
			return nil
		}
	}
	data, visit, reason := s.readFile(rel)
	if reason != "" {
		s.skip(rel, reason)
	}
	if len(data) == 0 {
		return nil
	}
	s.finish()
	target := filepath.Join(s.dir, rel)
	if s.scope == finding.ScopeHome || s.linksOnly { // other paths have no links
		target = realPath(target)
	}
	s.current = &file{
		source: s, rel: rel, real: target, visit: visit,
		perm: uint32(visit.info.Mode().Perm()), modTime: visit.info.ModTime(), data: data, hint: hint,
	}
	return s.current
}

// finish completes the file that was opened last. A scanner reads one file after
// the other.
func (s *scan) finish() {
	if s.current != nil {
		s.current.sweep()
		s.current = nil
	}
}

// incomplete lists the file as not fully inspected.
func (f *file) incomplete(reason finding.SkipReason) {
	f.visit.reason = reason
	f.skip(f.rel, reason)
}

// hasRoom counts a finding and reports whether it is within the limits for a
// file and for a root. The first one over a limit is listed as a skip.
func (f *file) hasRoom() bool {
	if f.count++; f.count > maxFileFindings {
		if f.count == maxFileFindings+1 {
			f.incomplete(finding.SkipFindingLimit)
		}
		return false
	}
	if f.inRoot++; f.inRoot > maxRootFindings {
		f.visit.reason = finding.SkipFindingLimit
		if f.inRoot == maxRootFindings+1 {
			f.skip(".", finding.SkipFindingLimit)
		}
		return false
	}
	return true
}

// add records a finding. It is the only place that builds one: names from the
// file pass through classify.Label here.
func (f *file) add(kind finding.Kind, at *place, line int, t classify.Token) {
	if !f.hasRoom() {
		return
	}
	if f.shown == "" {
		f.shown = f.display(f.rel)
	}
	key := at.String()
	fd := finding.Finding{
		Kind: kind, Rule: t.Rule, Title: t.Title, Group: f.groupAt(at), Tool: f.tool,
		Provider: t.Provider, Class: t.Class, Prefix: t.Prefix, Fingerprint: t.Fingerprint,
		Base: t.Base, Why: t.Why, Path: f.shown, Line: line, Key: classify.Label(key),
		Scope: f.scope, Expires: t.Expires, Issued: t.Issued, Scopes: t.Scopes,
	}
	if kind != finding.KindLogin { // nothing was read for a login, so the file says nothing about its token
		fd.Perm, fd.PermKnown, fd.ModTime = f.perm, permKnown, f.modTime
	}
	f.found = append(f.found, located{fd, f.real, f.rel, key})
}

func (f *file) groupAt(at *place) finding.Group {
	if at != nil && at.mcp && f.group != finding.GroupCI {
		return finding.GroupMCP
	}
	return f.group
}

// login records a login whose token is not in the file.
func (f *file) login(provider string, at *place, line int) {
	f.add(finding.KindLogin, at, line, classify.Token{
		Rule: "keychain-login", Title: "Login held in the OS keychain", Provider: provider, Class: finding.ClassOAuthToken,
		Base: 1, Why: "the token is in the OS keychain and was not inspected",
	})
}

// named returns the root's files whose base name is accepted by match.
func (r root) named(match func(name string) bool) []string {
	var files []string
	for _, rel := range r.files {
		if match(filepath.Base(rel)) {
			files = append(files, rel)
		}
	}
	return files
}

func hasAnySuffix(s string, suffixes ...string) bool {
	return slices.ContainsFunc(suffixes, func(suffix string) bool { return strings.HasSuffix(s, suffix) })
}
