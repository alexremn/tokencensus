// SPDX-License-Identifier: Apache-2.0

// Command tokencensus inventories AI coding-tool logins, MCP credentials,
// local keys and CI tokens, and ranks them by rotation urgency. It never shows
// a secret value.
package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/alexremn/tokencensus/internal/classify"
)

// unstamped is the version of a build without -ldflags "-X main.version=...".
const unstamped = "dev"

var version = unstamped

// A build without the stamp, such as "go install ...@v0.1.0", still knows the
// version of its module.
func init() {
	if info, ok := debug.ReadBuildInfo(); ok {
		version = versionOf(version, info.Main.Version)
	}
}

func versionOf(stamped, module string) string {
	if stamped != unstamped || module == "" || module == "(devel)" {
		return stamped
	}
	return strings.TrimPrefix(module, "v") // as GoReleaser stamps it
}

const (
	exitOK         = 0
	exitError      = 1
	exitViolations = 2
)

// errViolations makes run return exitViolations without printing an error line.
var errViolations = errors.New("policy violations")

// env is everything the commands take from the process, so that tests can replace it.
type env struct {
	stdout  io.Writer
	stderr  io.Writer
	color   bool                   // stdout is a terminal, NO_COLOR is unset, TERM is not "dumb"
	now     func() time.Time       //
	newSalt func() []byte          // classify.NewSalt in production
	homeDir func() (string, error) // os.UserHomeDir in production
}

func main() {
	os.Exit(run(os.Args[1:], productionEnv()))
}

func productionEnv() env {
	return env{
		stdout:  os.Stdout,
		stderr:  os.Stderr,
		color:   isTerminal(os.Stdout) && os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb",
		now:     time.Now,
		newSalt: classify.NewSalt,
		homeDir: os.UserHomeDir,
	}
}

func isTerminal(f *os.File) bool {
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

// run executes one command line and returns the exit code.
func run(args []string, e env) int {
	return execute(newRootCmd(e), args, e)
}

// execute runs root and maps the outcome to an exit code. A panic value can
// hold scanned content, so it is never printed.
func execute(root *cobra.Command, args []string, e env) (code int) {
	defer func() {
		if recover() != nil {
			fmt.Fprintln(e.stderr, "tokencensus: internal error; details withheld so that scanned content cannot leak")
			code = exitError
		}
	}()
	// Execute adds hidden completion commands that echo their arguments to the
	// process's stderr. They do not exist yet here, so Find refuses them.
	err := errUnknownCommand
	if _, _, unknown := root.Find(args); unknown == nil {
		root.SetArgs(args)
		err = root.Execute()
	}
	switch {
	case err == nil:
		return exitOK
	case errors.Is(err, errViolations):
		return exitViolations
	}
	fmt.Fprintln(e.stderr, "tokencensus: "+classify.Clean(err.Error()))
	return exitError
}
