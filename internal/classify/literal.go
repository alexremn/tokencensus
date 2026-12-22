// SPDX-License-Identifier: Apache-2.0

package classify

import (
	"regexp"
	"slices"
	"strings"
	"unicode"
)

const (
	minLiteral   = 8
	maxLiteral   = 4096
	minDistinct  = 5
	minGenerated = 20 // letters and digits of a value that isGenerated accepts
)

var (
	// reference matches values that point to a secret kept elsewhere: shell,
	// CI, template and tool-specific interpolation, 1Password, sops, Vault, AWS,
	// or a ciphertext of dotenvx.
	// Interpolation must be closed: a random password can contain "${" or "{{".
	reference = regexp.MustCompile(`\$\{\{|\$\{[A-Za-z_][A-Za-z0-9_.]*([:?+=-][^{}]*)?\}|\$\([a-z][^()]*\)` +
		`|\{\{[^{}]+\}\}|\{env:[^{}]+\}|\{file:[^{}]+\}` +
		`|^\$[A-Za-z_][A-Za-z0-9_]*$|^%[A-Za-z_][A-Za-z0-9_]*%$` +
		`|^op://|^ENC\[|^vault:|^arn:aws:|^encrypted:`)
	allDigits = regexp.MustCompile(`^[0-9]+$`)
	// pathLike must not match a base64 secret, which can start with "/" and
	// hold more of them, but has no ".".
	pathLike = regexp.MustCompile(`^(~/|\./|\.\./|[A-Za-z]:\\)` +
		`|^\$[A-Za-z_][A-Za-z0-9_]*/[A-Za-z0-9._/-]*$` +
		`|^/(etc|usr|var|run|home|Users|opt|tmp|mnt|srv|root|app|data|secrets|workspace|private|Volumes)/[A-Za-z0-9._/-]*$` +
		`|^/[A-Za-z0-9_/-]*\.[A-Za-z0-9._/-]*$` +
		`|^[A-Za-z0-9._/-]+\.(json|pem|key|crt|cer|p12|pfx|jks|txt|ya?ml|env|toml|ini|conf|cfg|pub)$`)
)

// placeholderParts count only in text that reads as words: random text contains
// the short ones by chance.
var placeholderParts = []string{
	"changeme", "change-me", "change_me", "placeholder", "your", "xxxx", "dummy",
	"sample", "redacted", "replace", "insert", "todo", "fixme", "foobar", "omitted", "...", "***",
}

var placeholderValues = wordSet("true false null none nil undefined test secret password token")

// authModeWords is the vocabulary of ways to authenticate.
var authModeWords = wordSet("cram scram digest md5 sha sha1 sha256 sha384 sha512 1 256 384 512 plus plain login ntlm " +
	"gssapi kerberos negotiate basic bearer oauth oauth2 xoauth2 oauthbearer oidc saml ldap pam sso jwt mtls tls iam " +
	"device flow code token password secret client credentials private key post none required optional enabled " +
	"disabled true false trust peer ident anonymous external default auto native local interactive osxkeychain " +
	"keychain manager core store cache wincred libsecret include omit same origin " +
	"service account application managed identity workload authorization api header username aws4 hmac " +
	"in cluster config instance profile role federation")

// plainWords matches text that words splits without losing a character.
var plainWords = regexp.MustCompile(`^[A-Za-z0-9]+([-_. ]+[A-Za-z0-9]+)*$`)

// repeatsKey reports whether v only says what its key name says, like the
// documented default POSTGRES_PASSWORD=postgres. With a secret word in it, it is
// a weak secret that somebody chose: the value jwt-secret of JWT_SECRET signs real logins.
func repeatsKey(v string, keyWords []string) bool {
	return plainWords.MatchString(v) &&
		!slices.ContainsFunc(words(v), func(w string) bool { return secretWords[w] || !slices.Contains(keyWords, w) })
}

// isAuthMode reports whether v consists only of words that name a way to
// authenticate. One word outside the vocabulary makes it a possible secret,
// and so does a ":", which separates a user from a password.
func isAuthMode(v string) bool {
	parts := strings.FieldsFunc(strings.ToLower(v), func(r rune) bool { return strings.ContainsRune("-_. ", r) })
	return !slices.ContainsFunc(parts, func(part string) bool { return !authModeWords[part] })
}

func isReference(v string) bool {
	return reference.MatchString(v)
}

// shellExpansion matches what a shell replaces, after an escaped character.
var shellExpansion = regexp.MustCompile("^(?s:[^\\\\]|\\\\.)*?(\\$[A-Za-z_{(]|`)")

func isPlaceholder(v string) bool {
	return placeholderValues[strings.ToLower(v)] || distinctBytes(v) < minDistinct || saysPlaceholder(v)
}

// saysPlaceholder reports whether the text of s says that it is no real secret.
func saysPlaceholder(s string) bool {
	low := strings.ToLower(s)
	return strings.Contains(low, "example") || readsAsWords(s) &&
		slices.ContainsFunc(placeholderParts, func(part string) bool { return strings.Contains(low, part) })
}

// readsAsWords reports whether s has no digit and letters of one case only,
// which a random token almost never has.
func readsAsWords(s string) bool {
	return !strings.ContainsAny(s, "0123456789") && (s == strings.ToLower(s) || s == strings.ToUpper(s))
}

// isLiteral reports whether v can be a hardcoded secret when its key names one.
func isLiteral(v string) bool {
	return len(v) >= minLiteral && len(v) <= maxLiteral &&
		!strings.ContainsFunc(v, unicode.IsSpace) &&
		!isReference(v) && !isPlaceholder(v) &&
		!allDigits.MatchString(v) && !pathLike.MatchString(v)
}

var (
	// noSecret matches random-looking values that identify something or that
	// everybody may know: a UUID, a digest, an address on a blockchain, the public half of an SSH host key
	// or an age key, and the keys that Mapbox, Stripe and Clerk put in every
	// browser. "pk_" alone is no such sign: ClickUp's personal tokens and
	// Klaviyo's private keys start with it.
	noSecret = regexp.MustCompile(`^[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}$|^(?i:sha[0-9]+:)|^0x[0-9A-Fa-f]{40}$` +
		`|^AAAA[A-Za-z0-9+/]+=*$|^age1[a-z0-9]+$|^pk\.eyJ|^pk_(test|live)_`)
	slashed = regexp.MustCompile(`^/?[A-Za-z0-9._=-]+(/[A-Za-z0-9._=-]+)+$`)
)

// isIdentifier reports whether v, however random, is no secret by its shape.
func isIdentifier(v string) bool {
	// Base64 has a "/" too, but no ".", "_" or "-" with it, and letters of both cases.
	isPath := slashed.MatchString(v) && (strings.ContainsAny(v, "._-") || v == strings.ToLower(v))
	return isPath || noSecret.MatchString(v) ||
		slices.ContainsFunc(words(v), isPublicWord) // sb_publishable_...
}

// isGenerated reports whether v looks like the output of a random generator and
// not like words, a version, a date or a path. In random text the kind of
// character (lower case, upper case, digit) changes often, in words rarely: it
// asks for one change in six characters, two of them next to a digit.
func isGenerated(v string) bool {
	var length, changes, atDigit int
	var last byte // 0 after a separator
	for i := range len(v) {
		kind := byte(0)
		switch c := v[i]; {
		case 'a' <= c && c <= 'z':
			kind = 'a'
		case 'A' <= c && c <= 'Z':
			kind = 'A'
		case '0' <= c && c <= '9':
			kind = '0'
		}
		if kind != 0 {
			length++
		}
		if kind != 0 && last != 0 && kind != last {
			if kind == '0' || last == '0' {
				atDigit++
			}
			if last != 'A' || kind != 'a' { // a capitalised word
				changes++
			}
		}
		last = kind
	}
	return length >= minGenerated && atDigit >= 2 && changes*6 >= length
}

// distinctBytes counts the different bytes of s.
func distinctBytes(s string) int {
	var seen [256]bool
	n := 0
	for i := range len(s) {
		if !seen[s[i]] {
			seen[s[i]] = true
			n++
		}
	}
	return n
}
