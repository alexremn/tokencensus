// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/alexremn/tokencensus/internal/classify"
	"github.com/alexremn/tokencensus/internal/finding"
)

func scanDotenv(s *source) {
	files := s.named(isDotenv)
	// Files that are read for every kind of secret come first: a link with the
	// name of an example must not decide how its target is read.
	for _, example := range []bool{false, true} {
		for _, rel := range files {
			if hasAnySuffix(rel, ".example", ".sample", ".template", ".dist", ".defaults") != example {
				continue
			}
			if f := s.open(rel, classify.Hint{PatternOnly: example}); f != nil {
				f.readDotenv()
			}
		}
	}
}

func scanAWS(s *source) {
	f := s.open(filepath.Join(".aws", "credentials"), classify.Hint{Provider: "aws"})
	if f == nil {
		return
	}
	pairs := f.pairs(iniPair)
	temporary := map[string]bool{} // sections with a session token
	for _, p := range pairs {
		if p.key == "aws_session_token" {
			temporary[p.section] = true
		}
	}
	for _, p := range pairs {
		h := f.hintAt(p.place())
		h.Known = p.key == "aws_secret_access_key" || p.key == "aws_session_token"
		if p.key == "aws_secret_access_key" && temporary[p.section] {
			h.Rule, h.Title = "aws-temporary-secret-access-key", "AWS secret access key (temporary)"
			h.Base, h.Why = 2, "secret key of temporary STS credentials"
		}
		f.inspect(p.place(), p.value, p.line, 1, h)
	}
}

func scanNpmrc(s *source) {
	for _, rel := range s.named(func(name string) bool { return name == ".npmrc" }) {
		if f := s.open(rel, classify.Hint{}); f != nil {
			f.refine = refineNpmrc
			f.inspectPairs(f.pairs(npmrcPair))
		}
	}
}

// refineNpmrc reads a key like "//registry.example/npm/:_authToken". Words in the
// address say nothing about the secret.
func refineNpmrc(at *place, h *classify.Hint) {
	name := at.key[strings.LastIndexByte(at.key, ':')+1:]
	h.Key, h.Known = lastBytes(name, maxKeyBytes), name == "_auth"
	if strings.HasPrefix(at.key, "//registry.npmjs.org/") {
		h.Provider = "npm"
	}
}

func scanPypirc(s *source) {
	if f := s.open(".pypirc", classify.Hint{}); f != nil {
		f.inspectPairs(f.pairs(iniPair))
	}
}

func (f *file) inspectPairs(pairs []pair) {
	for _, p := range pairs {
		f.inspect(p.place(), p.value, p.line, 1, f.hintAt(p.place()))
	}
}

// scanKubeconfig reads the users of a kubeconfig. Exec plugins and paths are
// references to credentials, not credentials.
func scanKubeconfig(s *source) {
	f := s.open(filepath.Join(".kube", "config"), classify.Hint{Provider: "kubernetes"})
	if f == nil {
		return
	}
	for _, doc := range f.yamlTree() {
		for _, item := range doc.get("users").elements() {
			name := &place{name: "users[" + tail(item.get("name").text(), maxPlaceBytes) + "]"}
			if user := item.get("user"); user.is(nodeMap) {
				f.readKubeUser(user, name)
			}
		}
	}
}

func (f *file) readKubeUser(user *node, at *place) {
	for _, static := range []struct{ field, rule, title, why string }{
		{"token", "kube-static-token", "Kubernetes static bearer token", "static cluster credential, not an exec plugin"},
		{"client-key-data", "kube-client-key", "Kubernetes client private key", "static client-certificate key"},
		{"password", "kube-basic-password", "Kubernetes basic-auth password", "static cluster password"},
	} {
		value := user.get(static.field)
		if !value.is(nodeString) {
			continue
		}
		h := f.hint
		h.Key, h.Known, h.Class = static.field, true, finding.ClassKubeStatic
		h.Rule, h.Title, h.Base, h.Why = static.rule, static.title, 4, static.why
		if static.field != "client-key-data" {
			f.inspectNode(value, at.child(static.field), h)
			continue
		}
		// Base64 may be wrapped, but it is one value.
		before := len(f.found)
		f.inspect(at.child(static.field), strings.Join(strings.Fields(value.str), ""), value.line, 0, h)
		for i := range f.found[before:] {
			key := &f.found[before+i]
			key.Issued, key.Expires = validity(user.get("client-certificate-data").text())
		}
	}
	if config := user.get("auth-provider").get("config"); config != nil {
		f.walk(config, at.child("auth-provider").child("config"))
	}
	env := at.child("exec").child("env")
	for _, variable := range user.get("exec").get("env").elements() {
		if value := variable.get("value"); value.is(nodeString) {
			name := env.child(variable.get("name").text())
			f.inspectNode(value, name, f.hintAt(name))
		}
	}
}

// validity returns the dates of a certificate in base64 of PEM, or zero times.
func validity(data string) (from, to time.Time) {
	text, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(data), ""))
	if err != nil {
		return time.Time{}, time.Time{}
	}
	block, _ := pem.Decode(text)
	if block == nil {
		return time.Time{}, time.Time{}
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return time.Time{}, time.Time{}
	}
	return cert.NotBefore, cert.NotAfter
}

func scanNetrc(s *source) {
	f := s.open(".netrc", classify.Hint{})
	if f == nil {
		return
	}
	words := f.netrcWords()
	var machine *place
	for i := 0; i < len(words); i++ {
		word := words[i]
		if word.text == "default" {
			machine = &place{name: "default"}
			continue
		}
		if !slices.Contains([]string{"machine", "login", "password", "account"}, word.text) || i+1 == len(words) {
			continue
		}
		i++
		value := words[i]
		if word.text == "machine" {
			machine = &place{name: "machine " + tail(value.text, maxPlaceBytes)}
			continue
		}
		at := machine.child(word.text)
		h := classify.Hint{PatternOnly: true}
		if word.text == "password" {
			h = classify.Hint{
				Key: lastBytes(at.String(), maxKeyBytes), Known: true, Rule: "netrc-password", Title: ".netrc password",
				Base: 3, Why: "static password or token for a network host",
			}
		}
		f.inspect(at, value.text, value.line, 0, h)
	}
}

type netrcWord struct {
	text string
	line int
}

// netrcWords returns the words of a .netrc file without macros, and inspects its
// comments. A word in double quotes can hold spaces.
func (f *file) netrcWords() []netrcWord {
	var words []netrcWord
	lines := f.lines()
	for i := 0; i < len(lines); i++ {
		expectValue := len(words) > 0 && words[len(words)-1].text == "password"
		for rest := strings.TrimSpace(lines[i]); rest != ""; rest = strings.TrimSpace(rest) {
			if rest[0] == '#' && !expectValue {
				f.comment(rest[1:], i+1)
				break
			}
			word, after := "", ""
			end := -1
			if rest[0] == '"' {
				end = closingQuote(rest[1:], '"')
			}
			if end >= 0 {
				word, after = strings.ReplaceAll(rest[1:1+end], `\"`, `"`), rest[end+2:]
			} else if space := strings.IndexAny(rest, " \t"); space >= 0 {
				word, after = rest[:space], rest[space:]
			} else {
				word = rest
			}
			if word == "macdef" && !expectValue { // the macro ends at an empty line
				for i < len(lines) && strings.TrimSpace(lines[i]) != "" {
					i++
				}
				break
			}
			words = append(words, netrcWord{word, i + 1})
			expectValue = word == "password" && !expectValue
			rest = after
		}
	}
	return words
}
