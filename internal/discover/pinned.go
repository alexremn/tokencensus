// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"net"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// unpinnedWhy says why an MCP server that holds a credential is a risk, or "".
// words is its command line.
func unpinnedWhy(words []string, endpoints ...string) string {
	if len(words) > 0 && runsUnpinned(words[0], words[1:]) {
		return "launches an unpinned package or image and hands it a hardcoded credential"
	}
	if slices.ContainsFunc(endpoints, isCleartext) {
		return "sends a hardcoded credential to a cleartext http endpoint"
	}
	return ""
}

var (
	// An exact version, without a range like "1.x" or "^1.2": npm takes "@1.2" as a range.
	npmVersion = regexp.MustCompile(`.@[0-9]+\.[0-9]+\.[0-9]+([-+][A-Za-z0-9.+-]+)?$`)
	// uv takes "@1.2" as "==1.2".
	pypiVersion = regexp.MustCompile(`==[0-9][^*]*$|@[0-9][^@*]*$`)
	gitCommit   = regexp.MustCompile(`[@#][0-9a-f]{40}(#|$)`)
	imageTag    = regexp.MustCompile(`:v?[0-9][^:/]*\.[^:/]*$`)
	// A path names a program of this machine, not a package to download.
	localPath = regexp.MustCompile(`^(\.{1,2}|~|[A-Za-z]:)?[/\\]|^file:`)

	variableAssignment = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)

	shellScriptFlag = regexp.MustCompile(`^(-[a-z]*c|/[cC])$`)
)

// launcher is a program that downloads what it runs.
type launcher struct {
	subcommands  []string // one of them must follow the program, after flags; none when empty
	packageFlags []string // their value names the package instead of the first operand
	valueFlags   []string // other flags whose value is the next argument
	isExact      func(spec string) bool
	hasDigest    bool // a digest anywhere pins the image: not every flag is known here
}

var (
	npmLauncher = launcher{
		packageFlags: []string{"--package", "-p"},
		valueFlags:   strings.Fields("--registry --cache --prefix --userconfig --workspace -w --call -c --dir -C --cwd"),
		isExact:      npmVersion.MatchString,
	}
	uvLauncher = launcher{
		packageFlags: []string{"--from"},
		valueFlags: strings.Fields("--python -p --with --with-requirements --index --default-index --index-url -i " +
			"--extra-index-url --env-file --directory --project --cache-dir"),
		isExact: pypiVersion.MatchString,
	}
	pipxLauncher = launcher{
		subcommands:  []string{"run"},
		packageFlags: []string{"--spec"},
		valueFlags:   strings.Fields("--python --index-url -i --pip-args"),
		isExact:      pypiVersion.MatchString,
	}
	dockerLauncher = launcher{
		subcommands: []string{"run", "container run"},
		valueFlags: strings.Fields("--context -c --host -H --config --log-level " +
			"-e --env -v --volume --name -p --publish --network --env-file -w --workdir -u --user " +
			"--mount --entrypoint -l --label --platform -m --memory --cpus --pull --restart --hostname -h --add-host " +
			"--security-opt --cap-add --cap-drop --shm-size --ulimit --tmpfs --device --dns --gpus --ipc --pid --runtime " +
			"--log-driver --log-opt"),
		isExact:   imageTag.MatchString,
		hasDigest: true,
	}
	launchers = map[string]launcher{
		"npx": npmLauncher, "bunx": npmLauncher, "pnpx": npmLauncher,
		"npm": npmLauncher.after("exec", "x"), "bun": npmLauncher.after("x"),
		"pnpm": npmLauncher.after("dlx"), "yarn": npmLauncher.after("dlx"),
		"uvx": uvLauncher, "uv": uvLauncher.after("tool run"), "pipx": pipxLauncher,
		"docker": dockerLauncher, "podman": dockerLauncher,
	}
)

// after returns the launcher for a program that has it as a subcommand.
func (l launcher) after(subcommands ...string) launcher {
	l.subcommands = subcommands
	return l
}

// runsUnpinned reports whether a command downloads and runs a package or image
// without an exact version. The script of a shell is looked into once.
func runsUnpinned(command string, args []string) bool {
	command, args = withoutEnv(command, args)
	if slices.Contains([]string{"sh", "bash", "zsh", "dash", "cmd"}, command) {
		i := slices.IndexFunc(args, shellScriptFlag.MatchString)
		if i < 0 {
			return false
		}
		words := strings.Fields(strings.Join(args[i+1:], " "))
		for j := range words {
			words[j] = strings.Trim(words[j], `"'`)
		}
		command, args = withoutEnv("env", words)
	}
	l, ok := launchers[command]
	if !ok {
		return false
	}
	if len(l.subcommands) > 0 {
		if args, ok = l.afterSubcommand(args); !ok {
			return false
		}
	}
	if l.hasDigest && slices.ContainsFunc(args, func(arg string) bool { return strings.Contains(arg, "@sha256:") }) {
		return false
	}
	return slices.ContainsFunc(l.packages(args), func(spec string) bool {
		if strings.Contains(spec, "://") {
			return !gitCommit.MatchString(spec)
		}
		return !l.isExact(spec) && !gitCommit.MatchString(spec) && !localPath.MatchString(spec)
	})
}

// withoutEnv returns the name and the arguments of the program that "env" starts,
// with or without variables, or those of the command itself.
func withoutEnv(command string, args []string) (program string, rest []string) {
	program = programName(command)
	if program != "env" {
		return program, args
	}
	for i, arg := range args {
		if !variableAssignment.MatchString(arg) && arg != "env" {
			return programName(arg), args[i+1:]
		}
	}
	return "", nil
}

// afterSubcommand returns what follows the subcommand, with flags before and
// between its words.
func (l launcher) afterSubcommand(args []string) (rest []string, ok bool) {
	for _, subcommand := range l.subcommands {
		rest, ok = args, true
		for _, word := range strings.Fields(subcommand) {
			for len(rest) > 0 && strings.HasPrefix(rest[0], "-") {
				if slices.Contains(l.valueFlags, rest[0]) && len(rest) > 1 {
					rest = rest[1:]
				}
				rest = rest[1:]
			}
			if ok = len(rest) > 0 && rest[0] == word; !ok {
				break
			}
			rest = rest[1:]
		}
		if ok {
			return rest, true
		}
	}
	return nil, false
}

// programName returns the name of a program without its directory and extension.
func programName(command string) string {
	command = strings.ToLower(command[strings.LastIndexAny(command, `/\`)+1:])
	return strings.TrimSuffix(strings.TrimSuffix(command, ".exe"), ".cmd")
}

// packages returns what a command line asks to download: the values of the
// package flags, or else the first argument that is neither a flag nor the
// value of one.
func (l launcher) packages(args []string) []string {
	var named []string
	for i := 0; i < len(args); i++ {
		flag, value, hasValue := strings.Cut(args[i], "=")
		switch {
		case slices.Contains(l.packageFlags, flag):
			if !hasValue && i+1 < len(args) {
				i++
				value = args[i]
			}
			named = append(named, value)
		case slices.Contains(l.valueFlags, args[i]):
			i++
		case strings.HasPrefix(args[i], "-"):
		case named == nil:
			return args[i : i+1]
		default:
			return named
		}
	}
	return named
}

// isCleartext reports whether endpoint is http to another machine.
func isCleartext(endpoint string) bool {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "http" || u.Hostname() == "localhost" {
		return false
	}
	ip := net.ParseIP(u.Hostname())
	return ip == nil || !ip.IsLoopback()
}
