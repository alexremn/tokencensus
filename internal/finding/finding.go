// SPDX-License-Identifier: Apache-2.0

// Package finding defines the data shared by the scanners, the scorer and the
// renderers. No field can hold a raw secret value: every string is either a
// constant chosen by the program or text that passed classify.Label or
// classify.Clean.
package finding

import "time"

// Kind says what a Finding is evidence of.
type Kind string

const (
	KindCredential Kind = "credential" // a secret value was read from a file
	KindLogin      Kind = "login"      // a login whose token is held outside files (OS keychain); nothing was read
	KindPosture    Kind = "posture"    // a risky CI or MCP configuration; no token involved
)

// Class is the token class. The set is closed (owner spec).
type Class string

const (
	ClassAPIKey      Class = "api_key"
	ClassOAuthToken  Class = "oauth_token" //nolint:gosec // the name of a class, not a credential
	ClassPAT         Class = "pat"
	ClassMCPEnv      Class = "mcp_env"
	ClassRunnerToken Class = "runner_token"
	ClassKubeStatic  Class = "kube_static"
	ClassCloudKey    Class = "cloud_key"
)

// Group is the scanner group a finding belongs to.
type Group string

const (
	GroupAICLI Group = "ai-cli"
	GroupMCP   Group = "mcp"
	GroupLocal Group = "local"
	GroupCI    Group = "ci"
)

// Scope is the kind of root the file was found under.
type Scope string

const (
	ScopeHome Scope = "home"
	ScopeRepo Scope = "repo"
)

// Git is the file's state in the enclosing git work tree, read from .git/index.
type Git string

const (
	GitNone      Git = "none"      // no enclosing work tree
	GitUntracked Git = "untracked" // in a work tree, not in the index
	GitTracked   Git = "tracked"   // in the index: committed or staged
	GitUnknown   Git = "unknown"   // the index could not be read or is an unsupported format
)

// Severity is the rotation urgency.
type Severity string

const (
	Critical Severity = "CRITICAL"
	High     Severity = "HIGH"
	Medium   Severity = "MEDIUM"
	Low      Severity = "LOW"
)

// Rank orders severities: Critical 4, High 3, Medium 2, Low 1, anything else 0.
func (s Severity) Rank() int {
	switch s {
	case Critical:
		return 4
	case High:
		return 3
	case Medium:
		return 2
	case Low:
		return 1
	}
	return 0
}

// Finding is one credential, login or posture problem.
type Finding struct {
	// Set by discover.
	ID          string    // hex(sha256(Rule, 0, Path, 0, Key))[:16]; location identity, no secret input
	Kind        Kind      //
	Rule        string    // rule id, e.g. "github-pat-classic"
	Title       string    // constant, e.g. "GitHub personal access token (classic)"
	Group       Group     //
	Tool        string    // constant, e.g. "claude-code"
	Provider    string    // constant from classify.Providers()
	Class       Class     // "" for posture
	Prefix      string    // constant from the pattern table; "" when the value has no known shape
	Fingerprint string    // 16 hex of HMAC-SHA256(run salt, value); "" for login, posture and a private key whose body was not read
	Base        int       // base points, 1..5
	Why         string    // constant: the reason for Base
	Path        string    // display path, passed through classify.Clean
	Line        int       // 1-based; 0 unknown
	Key         string    // key or entry name, passed through classify.Label
	Scope       Scope     //
	Perm        uint32    // permission bits (0o777 mask); valid when PermKnown
	PermKnown   bool      // false on Windows and for login findings
	ModTime     time.Time // file mtime; zero for login findings
	Git         Git       //
	Expires     time.Time // zero = unknown
	Issued      time.Time // zero = unknown
	Scopes      []string  // sanitised JWT / companion scopes
	Ignored     string    // why the ignore file of the repository accepts it, passed through classify.Label; "" when it does not

	// Set by score.Apply.
	Reuse    int      // files of the same scope in this run that hold the same Fingerprint (credentials only; 1 = unique)
	Points   int      //
	Severity Severity //
	Reasons  []string // constant texts with numbers; first is Why
}

// SkipReason is why a path was not inspected.
type SkipReason string

const (
	SkipPermission   SkipReason = "permission_denied"
	SkipTooLarge     SkipReason = "too_large"
	SkipNotRegular   SkipReason = "not_regular_file"
	SkipParse        SkipReason = "parse_error"
	SkipRead         SkipReason = "read_error"
	SkipWalkLimit    SkipReason = "walk_limit"
	SkipSymlink      SkipReason = "symlink"         // repo scope: the path leaves the repository through a symbolic link
	SkipFindingLimit SkipReason = "finding_limit"   // more findings than the cap of a file or a root
	SkipBadIgnore    SkipReason = "bad_ignore_file" // the ignore file has an entry that is not valid, so none of them counts
)

// Skip is a path that exists but was not inspected, or not fully.
type Skip struct {
	Path   string // display path, passed through classify.Clean
	Line   int    // 1-based; 0 when the reason is not about one line
	Reason SkipReason
	Scope  Scope // of the root the path belongs to
}

// Place is a line of a file.
type Place struct {
	Path string // display path, passed through classify.Clean
	Line int    // 1-based
}

// Blocks reports whether the skip stops `check` from passing: content of a
// repository that was not inspected. What a link outside points at is not its content.
func (s Skip) Blocks() bool { return s.Scope == ScopeRepo && s.Reason != SkipSymlink }

// Root is a scanned root as shown to the user.
type Root struct {
	Scope Scope
	Label string // "~" or the cleaned --repo argument
}

// Report is the result of one scan.
type Report struct {
	Version   string
	Generated time.Time
	Roots     []Root
	Findings  []Finding // scored; sorted by Severity desc, Path, Line, Key, Rule
	Ignored   []Finding // the same, those that an ignore file accepts
	Skipped   []Skip    // sorted by Path, Reason
	Unused    []Place   // entries of ignore files that accept no finding, in the order of the files
}

// Since is a credential's state relative to the start of an incident window.
type Since string

const (
	SinceNotAsked  Since = ""          // --since not given, or a posture step
	SinceUnchanged Since = "unchanged" // some location was last written before the window: assume exposed
	SinceChanged   Since = "changed"   // every location was written inside the window: rotated, or only refreshed
	SinceUnknown   Since = "unknown"   // no mtime (keychain login)
)

// Step is one item of the rotation checklist: one distinct credential, login
// or posture problem with every place it was found.
type Step struct {
	Severity Severity
	Title    string // constant
	Action   string // constant rotation instruction
	Since    Since
	Findings []Finding // at least one; same Fingerprint, or a single login/posture finding
}

// Triage is the result of `tokencensus triage`.
type Triage struct {
	Report   Report        // Findings narrowed to the preset
	Incident string        // preset name
	Since    time.Duration // 0 = not given
	Steps    []Step        // sorted by Severity desc, then Since (unchanged, unknown, changed, ""), then Title, then first Path
}

// Policy is the gate `tokencensus check` applies.
type Policy struct {
	FailOn            Severity // Critical, High or Medium
	MaxAgeDays        int      // 0 = off
	FailWorldReadable bool
}

// Policy names used in Violation.Policy.
const (
	PolicyFailOn        = "fail-on"
	PolicyMaxAge        = "max-age"
	PolicyWorldReadable = "world-readable"
	PolicyNotInspected  = "not-inspected"
)

// Violation is one finding, or one path that was not inspected, that breaks one policy.
type Violation struct {
	Policy  string
	Finding Finding // zero when Policy is PolicyNotInspected
	Skip    Skip    // set when Policy is PolicyNotInspected
}

// Verdict is the result of `tokencensus check`.
type Verdict struct {
	Report     Report
	Policy     Policy
	Violations []Violation // findings first, sorted like Report.Findings, then by Policy; then the paths not inspected, sorted like Report.Skipped
}

// Age is now minus Issued, or minus ModTime when Issued is zero, and 0 for a time
// in the future. ok is false when both are zero.
func (f Finding) Age(now time.Time) (age time.Duration, ok bool) {
	start := f.Issued
	if start.IsZero() {
		start = f.ModTime
	}
	if start.IsZero() {
		return 0, false
	}
	return max(0, now.Sub(start)), true
}

// AgeDays is Age in whole days, rounded down. ok is as for Age.
func (f Finding) AgeDays(now time.Time) (days int, ok bool) {
	age, ok := f.Age(now)
	return int(age / (24 * time.Hour)), ok
}

// GroupReadable reports whether the file's group may read it; false when the
// mode is unknown.
func (f Finding) GroupReadable() bool {
	return f.PermKnown && f.Perm&0o040 != 0
}

// WorldReadable reports whether every user may read the file; false when the
// mode is unknown.
func (f Finding) WorldReadable() bool {
	return f.PermKnown && f.Perm&0o004 != 0
}

// Expired reports whether the credential has a known expiry that is not after now.
func (f Finding) Expired(now time.Time) bool {
	return !f.Expires.IsZero() && !f.Expires.After(now)
}

// Counts returns the number of findings per severity.
func Counts(fs []Finding) (critical, high, medium, low int) {
	for _, f := range fs {
		switch f.Severity {
		case Critical:
			critical++
		case High:
			high++
		case Medium:
			medium++
		case Low:
			low++
		}
	}
	return critical, high, medium, low
}

// SeverityOf maps points to a severity.
func SeverityOf(points int) Severity {
	switch {
	case points >= 5:
		return Critical
	case points == 4:
		return High
	case points >= 2:
		return Medium
	default:
		return Low
	}
}
