// SPDX-License-Identifier: Apache-2.0

// Package classify is the only place that looks at raw secret values. It turns
// a value into a Token, which describes the credential without holding any byte
// of it, and it sanitises names, paths and messages before they are shown.
package classify

import (
	"cmp"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/alexremn/tokencensus/internal/finding"
)

// Hint is what the caller knows about a value from the file structure.
type Hint struct {
	Key         string        // key name; may hold the names above the leaf when they say more ("openai_refresh")
	Known       bool          // the structure says this is a credential: report it even with no known shape or key name
	Class       finding.Class // class when no pattern decides; with Known it overrides the pattern's class
	Provider    string        // provider when neither a pattern nor the key name decides
	Rule        string        // rule id when no pattern decides; default "generic-secret"
	Title       string        // title when no pattern decides; default "Hardcoded secret"
	Base        int           // base points when no pattern decides; default 2
	Why         string        // reason for Base when no pattern decides; default "secret of unknown type"
	PatternOnly bool          // disable the key-name tier and the URL tier (CI YAML, example files)
	Shell       bool          // a shell expands the value: what it puts together was not written down by anybody
}

// Token is the safe description of one credential. It holds no byte of the value.
type Token struct {
	Rule        string
	Title       string
	Provider    string
	Class       finding.Class
	Prefix      string // constant from the pattern table; "" when the value has no known shape
	Fingerprint string
	Base        int
	Why         string
	Expires     time.Time
	Issued      time.Time
	Scopes      []string
}

// Inspector classifies values and fingerprints them with the salt of one run.
type Inspector struct{ salt []byte }

// NewInspector returns an Inspector that fingerprints with salt.
func NewInspector(salt []byte) *Inspector {
	return &Inspector{salt: salt}
}

// NewSalt returns a random 32-byte salt. It must never be shown or stored.
func NewSalt() []byte {
	salt := make([]byte, 32)
	rand.Read(salt) // never fails: crypto/rand ends the program instead
	return salt
}

// Inspect reports whether value is a credential and describes it. A value is
// recognised by its shape, as a URL with a credential in it, or by its key name
// or place in the file, in this order.
func (in *Inspector) Inspect(value string, h Hint) (Token, bool) {
	v := unwrap(value)
	if v == "" {
		return Token{}, false
	}
	keyWords := words(h.Key)
	p, secret, ok, placeholder := findPattern(value, keyWords)
	if ok {
		return in.fromPattern(p, secret, h), true
	}
	if h.PatternOnly || isReference(v) {
		return Token{}, false
	}
	if strings.Contains(v, "://") {
		// A URL without a credential in it is never a secret by its key name.
		secret, ok := urlSecret(v, keyWords)
		if !ok || h.Shell && shellExpansion.MatchString(secret) {
			return Token{}, false
		}
		h.Rule, h.Title = "url-credential", "Credential embedded in a URL"
		h.Base, h.Why = 2, "password or token embedded in a URL"
		return in.fromHint(secret, h), true
	}
	// A placeholder with the shape of a token is one under any key name.
	if placeholder || h.Shell && shellExpansion.MatchString(v) {
		return Token{}, false
	}
	if isNamedSecret(keyWords, v) || h.Known && !isPlaceholder(v) {
		return in.fromHint(v, h), true
	}
	return Token{}, false
}

// CutTokens returns text without its tokens of a known shape, except private
// keys, and calls found for each of them.
func (in *Inspector) CutTokens(text string, h Hint, found func(Token)) string {
	keyWords := words(h.Key)
	for _, row := range patterns {
		if row.rule == rulePrivateKey || !strings.Contains(text, row.marker) {
			continue
		}
		text = row.re.ReplaceAllStringFunc(text, func(match string) string {
			if !isPlaceholderMatch(row, match) && !isPublicByDesign(row, match, keyWords) {
				found(in.fromPattern(row, match, h))
			}
			return " "
		})
	}
	return text
}

// fromPattern describes a credential with a known shape.
func (in *Inspector) fromPattern(p pattern, secret string, h Hint) Token {
	t := Token{
		Rule: p.rule, Title: p.title, Provider: p.provider, Class: p.class, Prefix: p.prefix,
		Fingerprint: in.fingerprint(secret), Base: p.base, Why: p.why,
	}
	if p.provider == providerUnknown {
		// A JWT or a PEM key does not say who issued it; the file may.
		t.Provider = providerFor(h)
		if h.Known && h.Rule != "" {
			t = in.fromHint(secret, h)
			t.Prefix = p.prefix
		}
	}
	if h.Known && h.Class != "" {
		t.Class = h.Class
	}
	if p.rule == ruleJWT {
		t.Expires, t.Issued, t.Scopes = jwtClaims(secret)
	}
	return t
}

// fromHint describes a credential without a known shape from its key name and
// its place in the file. The hint wins over what the key name suggests, except
// for provider and class, where the key name is the more specific source.
func (in *Inspector) fromHint(secret string, h Hint) Token {
	ws := words(h.Key)
	d := Token{Rule: "generic-secret", Title: "Hardcoded secret", Base: 2, Why: "secret of unknown type"}
	if h.Rule == "" {
		switch {
		case isAWSSecretKey(ws):
			d = Token{Rule: "aws-secret-access-key", Title: "AWS secret access key", Base: 4, Why: "static cloud key"}
		case isAWSSessionToken(ws):
			d = Token{Rule: "aws-session-token", Title: "AWS session token", Base: 2, Why: "temporary STS credentials"}
		case !h.Known && secretWord(ws) == otherKey:
			d = Token{Rule: "possible-secret", Title: "Possible secret", Base: 1, Why: "random-looking value under a name that only ends in \"key\""}
		case !h.Known && secretWord(ws) == longerName:
			d = Token{Rule: "possible-secret", Title: "Possible secret", Base: 1, Why: "random-looking value under a name that has the name of a secret in it"}
		case slices.Contains(ws, "refresh"):
			d.Base = 3
		}
	}
	return Token{
		Rule: cmp.Or(h.Rule, d.Rule), Title: cmp.Or(h.Title, d.Title),
		Provider: providerFor(h), Class: cmp.Or(classOf(ws), h.Class, finding.ClassAPIKey),
		Fingerprint: in.fingerprint(secret), Base: cmp.Or(h.Base, d.Base), Why: cmp.Or(h.Why, d.Why),
	}
}

func providerFor(h Hint) string {
	return cmp.Or(providerOf(words(h.Key)), h.Provider, providerUnknown)
}

// fingerprint identifies equal secrets within one run. Without the salt it
// cannot be brute-forced, even for a guessable secret. A private key whose body
// was not in the value has none, so that two such keys never look equal.
func (in *Inspector) fingerprint(secret string) string {
	if secret == "" {
		return ""
	}
	mac := hmac.New(sha256.New, in.salt)
	mac.Write([]byte(secret))
	return hex.EncodeToString(mac.Sum(nil)[:8])
}

// unwrap removes surrounding space, one pair of quotes and an authentication scheme.
func unwrap(value string) string {
	v := strings.TrimSpace(value)
	if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
		v = strings.TrimSpace(v[1 : len(v)-1])
	}
	for _, scheme := range []string{"Bearer ", "Basic ", "Token ", "ApiKey "} {
		if len(v) > len(scheme) && strings.EqualFold(v[:len(scheme)], scheme) {
			return strings.TrimSpace(v[len(scheme):])
		}
	}
	return v
}

// portInURL matches what follows the ":" of a host, not of a user name.
var portInURL = regexp.MustCompile(`^[0-9]*[/?]`)

// urlSecret returns the literal password of a URL or connection string, or else
// the first literal query parameter with a secret's name. A parse error is
// dropped, never reported: it quotes the URL. keyWords are the words of the key
// that holds the URL.
func urlSecret(v string, keyWords []string) (secret string, ok bool) {
	// A placeholder or a key that is public by design is no password either.
	isPassword := func(s string) bool {
		_, _, _, dropped := findPattern(s, keyWords)
		return isLiteral(s) && !dropped
	}
	v = strings.TrimPrefix(v, "jdbc:")
	// sqlserver://host;user=u;password=p. First, because a ":" or "@" in this
	// password makes the rest look like user information.
	for item := range strings.SplitSeq(v, ";") {
		name, value, _ := strings.Cut(item, "=")
		name, value = strings.TrimSpace(name), strings.TrimSpace(value)
		if strings.EqualFold(name, "password") || strings.EqualFold(name, "pwd") {
			return value, isPassword(value)
		}
	}
	u, err := url.Parse(v)
	if err != nil || u.User == nil {
		// Also without an error: in "app:42#x@db" a parser sees port 42 and a fragment.
		if password := rawURLPassword(v); isPassword(password) {
			return password, true
		}
	}
	if err != nil {
		return "", false
	}
	password, _ := u.User.Password()
	isLocalDefault := password == u.User.Username() && isLocalHost(u.Hostname())
	if isPassword(password) && !isLocalDefault {
		return password, true
	}
	// Not u.Query(): its map has no order.
	for pair := range strings.SplitSeq(u.RawQuery, "&") {
		name, raw, _ := strings.Cut(pair, "=")
		param, err := url.QueryUnescape(raw)
		if err == nil && isNamedSecret(words(name), param) && isPassword(param) {
			return param, true
		}
	}
	return "", false
}

// hostWithoutDomain does not match an address: an IPv6 one has no dot either.
var hostWithoutDomain = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]*$`)

// isLocalHost reports whether host is this machine or a name that only a local
// network knows, like "db" in a compose file. There, a password equal to its
// user name is the default of a development service.
func isLocalHost(host string) bool {
	addr, err := netip.ParseAddr(host)
	return hostWithoutDomain.MatchString(host) || err == nil && addr.IsLoopback()
}

// rawURLPassword returns the text between the user name and the last "@" of
// scheme://user:password@..., for passwords with unescaped characters and for
// addresses like tcp(host:3306). It is empty when the "@" is in a path or query.
func rawURLPassword(v string) string {
	_, rest, _ := strings.Cut(v, "://")
	at := strings.LastIndex(rest, "@")
	if at < 0 {
		return ""
	}
	user, password, _ := strings.Cut(rest[:at], ":")
	if strings.ContainsAny(user, "/?#[") || portInURL.MatchString(password) {
		return ""
	}
	return password
}
