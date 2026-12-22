// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/alexremn/tokencensus/internal/classify"
	"github.com/alexremn/tokencensus/internal/discover"
	"github.com/alexremn/tokencensus/internal/finding"
	"github.com/alexremn/tokencensus/internal/score"
)

func newRootCmd(e env) *cobra.Command {
	root := &cobra.Command{
		Use:                "tokencensus",
		Short:              "Inventory AI tool logins, MCP credentials, .env keys and CI tokens",
		SilenceUsage:       true,
		SilenceErrors:      true, // run prints the one error line, sanitised
		DisableSuggestions: true, // they would add lines to it
		CompletionOptions:  cobra.CompletionOptions{DisableDefaultCmd: true},
	}
	root.SetOut(e.stdout)
	root.SetErr(e.stderr)
	root.SetFlagErrorFunc(flagError)
	root.AddCommand(newScanCmd(e), newTriageCmd(e), newCheckCmd(e), newVersionCmd(e))
	refuseUnknownHelpTopics(root)
	return root
}

// refuseUnknownHelpTopics makes "help <topic>" fail like an unknown command.
// By default cobra echoes the raw arguments and succeeds. It must run after
// the commands are added: cobra creates a help command only for a root with
// subcommands.
func refuseUnknownHelpTopics(root *cobra.Command) {
	root.InitDefaultHelpCmd()
	for _, cmd := range root.Commands() {
		if cmd.Name() == "help" {
			cmd.Args = func(_ *cobra.Command, topic []string) error {
				if _, _, err := root.Find(topic); err != nil {
					return errUnknownCommand
				}
				return nil
			}
		}
	}
}

// errUnknownCommand and the errors below replace those of cobra and pflag, which
// repeat the command line: a secret can be typed, or pasted, in the wrong place.
var errUnknownCommand = errors.New("unknown command; see tokencensus --help")

func noArguments(_ *cobra.Command, args []string) error {
	if len(args) > 0 {
		return errors.New("this command takes no arguments")
	}
	return nil
}

// flagError names the flag only when it is one of ours.
func flagError(_ *cobra.Command, err error) error {
	var missing *pflag.ValueRequiredError
	if errors.As(err, &missing) {
		return fmt.Errorf("--%s needs a value", missing.GetFlag().Name)
	}
	var invalid *pflag.InvalidValueError
	if errors.As(err, &invalid) {
		return fmt.Errorf("invalid value for --%s", invalid.GetFlag().Name)
	}
	return errors.New("unknown flag; see --help")
}

// sourceFlags are the flags that say what scan, triage and check read.
type sourceFlags struct {
	set       *pflag.FlagSet
	home      string
	noHome    bool
	repos     []string
	ci        bool
	noIgnore  bool
	providers []string
}

func addSourceFlags(cmd *cobra.Command) *sourceFlags {
	flags := cmd.Flags()
	f := &sourceFlags{set: flags}
	flags.StringVar(&f.home, "home", "~", "home directory to scan")
	flags.BoolVar(&f.noHome, "no-home", false, "do not scan a home directory")
	flags.StringArrayVar(&f.repos, "repo", nil, "repository `path` to scan (repeatable)")
	flags.BoolVar(&f.ci, "ci", false, "also read workflows, GitLab CI and runner configs")
	flags.StringSliceVar(&f.providers, "providers", nil, "keep only these `providers` (comma-separated, repeatable)")
	return f
}

// addIgnoreFlag is for the commands that apply the ignore files. triage does not:
// in an incident, a place that was accepted before can hold what leaked.
func addIgnoreFlag(cmd *cobra.Command, f *sourceFlags) {
	cmd.Flags().BoolVar(&f.noIgnore, "no-ignore", false, "do not apply the "+discover.IgnoreFile+" of the repositories")
}

// resolveSources checks the source flags. Its messages name the flag and never
// the value, which can be a token typed in the wrong place.
func resolveSources(f *sourceFlags, e env) (discover.Options, error) {
	o := discover.Options{CI: f.ci, NoIgnore: f.noIgnore}
	if f.set.Changed("providers") && len(f.providers) == 0 {
		return o, errors.New("--providers must name at least one provider")
	}
	for _, provider := range f.providers {
		if err := requireOneOf("--providers", provider, classify.Providers()); err != nil {
			return o, err
		}
	}
	if f.noHome && f.set.Changed("home") {
		return o, errors.New("--home and --no-home cannot be used together")
	}
	if f.noHome && len(f.repos) == 0 {
		return o, errors.New("nothing to scan: --no-home needs at least one --repo")
	}
	if !f.noHome {
		home := f.home
		if rest, ok := strings.CutPrefix(home, "~"); ok && (rest == "" || rest[0] == '/') {
			dir, err := e.homeDir()
			if err != nil {
				return o, errors.New("the home directory is unknown: set HOME, or pass --home or --no-home")
			}
			home = filepath.Join(dir, rest)
		}
		dir, ok := directory(home)
		if !ok {
			return o, errors.New("--home must be an existing directory")
		}
		o.Home = dir
	}
	for i, repo := range f.repos {
		dir, ok := directory(repo)
		if !ok {
			return o, fmt.Errorf("--repo must be an existing directory (--repo number %d is not)", i+1)
		}
		o.Repos = append(o.Repos, discover.Repo{Dir: dir, Label: filepath.ToSlash(filepath.Clean(repo))})
	}
	return o, nil
}

// directory returns the absolute path of an existing directory. An empty path,
// as from an unset shell variable, is none; it must not mean the current one.
func directory(path string) (abs string, ok bool) {
	info, err := os.Stat(path)
	if err != nil || !info.IsDir() {
		return "", false
	}
	abs, err = filepath.Abs(path)
	return abs, err == nil
}

// requireOneOf refuses a value that is not allowed, without echoing it.
func requireOneOf(flag, value string, allowed []string) error {
	if slices.Contains(allowed, value) {
		return nil
	}
	return fmt.Errorf("%s must be one of: %s", flag, strings.Join(allowed, ", "))
}

// scanReport scans the sources and scores what it finds.
func scanReport(o discover.Options, providers []string, e env) finding.Report {
	o.Inspector = classify.NewInspector(e.newSalt())
	now := e.now().UTC().Truncate(time.Second)
	res := discover.Scan(o)
	// The filters come last: a credential's other places count for its score
	// whatever provider they are attributed to, and also when they are ignored.
	open, ignored := score.SplitIgnored(score.FilterProviders(score.Apply(res.Findings, now), providers))
	return finding.Report{
		Version:   version,
		Generated: now,
		Roots:     res.Roots,
		Findings:  open,
		Ignored:   ignored,
		Skipped:   res.Skipped,
		Unmatched: res.Unmatched,
	}
}
