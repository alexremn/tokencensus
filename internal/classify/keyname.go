// SPDX-License-Identifier: Apache-2.0

package classify

import (
	"regexp"
	"slices"
	"strings"

	"github.com/alexremn/tokencensus/internal/finding"
)

var (
	camelBoundary = regexp.MustCompile(`([a-z])([A-Z])`)
	// After a digit only a capitalised word starts a new one: oauth2Token, but K8S.
	digitBoundary = regexp.MustCompile(`([0-9])([A-Z][a-z])`)
	keyWord       = regexp.MustCompile(`[a-z0-9]+`)
	// qualifier words at the end of a name do not change what it names.
	qualifier = regexp.MustCompile("^(base|value|val|prod|prd|production|dev|development|readonly|staging|stage|stg|qa|uat|sandbox|live|test|old|new|" +
		"current|previous|primary|secondary|backup|personal|base64|b64|hex|v[1-9]|[0-9]+)$")
)

// words splits a key name: "oauth2Token" gives oauth2, token.
func words(key string) []string {
	key = camelBoundary.ReplaceAllString(key, "$1 $2")
	key = digitBoundary.ReplaceAllString(key, "$1 $2")
	return keyWord.FindAllString(strings.ToLower(key), -1)
}

var secretWords = wordSet("token secret password passwd pwd apikey credential credentials auth authorization " +
	"bearer pat passphrase pass pgpassword pw passcode creds")

// hiddenWords are never part of the name of something public. A name with one of
// them and "public" belongs to a secret that was given a public name by mistake.
var hiddenWords = wordSet("secret password passwd pwd pw pass passphrase passcode credential credentials creds private")

func isPublicWord(word string) bool { return word == "public" || word == "publishable" }

// keyQualifiers are the words that make a following "key" a secret: "api key",
// but not "cache key".
var keyQualifiers = wordSet("api access secret private auth encryption signing master app license service account " +
	"session client admin deploy ssh gpg jwt hmac")

// otherKey is the secretWord of a name that only ends in "key", such as
// MISTRAL_KEY or KEY. There are more vendors than a list can hold, and such a name is
// also used for what is no secret, so there the value decides: see isGenerated and isIdentifier.
const otherKey = "other key"

const (
	// severalSecrets is the secretWord of a name in the plural, such as API_KEYS.
	// TOKENS can also be a number or a list of words, so its value must look random.
	severalSecrets = "several secrets"
	// longerName is the secretWord of a name that goes on behind a secret's name,
	// such as API_KEY_ALICE. There the value decides, as for otherKey.
	longerName = "longer name"
)

// aboutSecret are the words behind a secret's name that make it the name of
// something else: an attribute of the secret, or a "token" of a blockchain.
var aboutSecret = wordSet("id ids name names url uri endpoint host file path dir header helper var env ref arn type kind format " +
	"method algorithm version hash hashes digest checksum sha sha1 sha256 sha512 md5 fingerprint thumbprint salt prefix suffix " +
	"length size count limit max min per ttl age expiry expires expiration date issuer audience scope scopes user username " +
	"template address contract mint program table bucket sid kid uid uuid guid pub cert certificate bcrypt")

// quietKeyWords are the words of a "key" that is no secret even when its value
// is random: it identifies something (idempotency, kms), or every browser gets it.
var quietKeyWords = wordSet("idempotency kms anon site sentry posthog")

// providerWords maps a vendor's name to a provider. "unknown" ends the search: an
// Azure OpenAI key is not an OpenAI key. "" names a vendor but no provider:
// Amazon Ads is not AWS, but AMAZON_KEY is still a secret's name.
var providerWords = map[string]string{
	"amazon":    "",
	"azure":     providerUnknown,
	"anthropic": "anthropic", "claude": "anthropic",
	"openai": "openai", "codex": "openai", "chatgpt": "openai",
	"github": "github", "gh": "github", "ghcr": "github",
	"gitlab": "gitlab",
	"aws":    "aws", "amazonaws": "aws", "bedrock": "aws",
	"google": "google", "gemini": "google", "gcp": "google", "vertex": "google",
	"hf": "huggingface", "huggingface": "huggingface",
	"npm": "npm", "npmjs": "npm",
	"pypi": "pypi", "twine": "pypi",
	"slack":      "slack",
	"stripe":     "stripe",
	"openrouter": "openrouter",
	"groq":       "groq",
	"xai":        "xai", "grok": "xai",
	"perplexity": "perplexity", "pplx": "perplexity",
	"kube": "kubernetes", "k8s": "kubernetes", "kubernetes": "kubernetes",
}

func wordSet(list string) map[string]bool {
	set := map[string]bool{}
	for _, w := range strings.Fields(list) {
		set[w] = true
	}
	return set
}

// secretWord returns the word that makes a key with these words the name of a
// secret, or "".
func secretWord(ws []string) string {
	if slices.ContainsFunc(ws, isPublicWord) && !slices.ContainsFunc(ws, func(w string) bool { return hiddenWords[w] }) {
		return ""
	}
	n := len(ws)
	for n > 0 && (qualifier.MatchString(ws[n-1]) || isVendor(ws[n-1])) {
		n--
	}
	if n == 0 {
		return ""
	}
	last := strings.TrimSuffix(ws[n-1], "s")
	isPlural := last != ws[n-1]
	isNamedKey := last == "key" && (n > 1 && keyQualifiers[ws[n-2]] || slices.ContainsFunc(ws, isVendor))
	switch {
	case secretWords[ws[n-1]]: // before the plural: pass, credentials
		return ws[n-1]
	case last == "key" && n > 1 && isPublicWord(ws[n-2]): // GITHUB_SECRET_PUBLIC_KEY
		return ""
	case isPlural && (isNamedKey || secretWords[last]):
		return severalSecrets
	case isNamedKey:
		return "key"
	case last == "key" && slices.ContainsFunc(ws, func(w string) bool { return quietKeyWords[w] }):
		return ""
	case last == "key":
		return otherKey
	case goesOnBehindSecret(ws[:n]):
		return longerName
	}
	return ""
}

// goesOnBehindSecret reports whether words that do not end in a secret's name
// hold one, and no word behind it says that they name something else. "auth",
// "bearer", "pass" and "pat" do not count: they begin names of much else.
func goesOnBehindSecret(ws []string) bool {
	for i, w := range ws {
		one := strings.TrimSuffix(w, "s")
		isSecret := one == "key" && i > 0 && (keyQualifiers[ws[i-1]] || isVendor(ws[i-1])) || secretWords[w] || secretWords[one]
		if isSecret && !slices.Contains([]string{"auth", "authorization", "bearer", "pass", "pat"}, w) {
			return !slices.ContainsFunc(ws[i+1:], func(w string) bool { return aboutSecret[w] || quietKeyWords[w] })
		}
	}
	return false
}

func isVendor(word string) bool {
	_, ok := providerWords[word]
	return ok
}

var (
	// listItem matches an element of a list such as "a, b" or ["a","b"], or the whole of another value.
	listItem  = regexp.MustCompile(`[^][,;|"'\s]+`)
	itemLabel = regexp.MustCompile(`^[A-Za-z0-9_-]{1,20}[:=]`) // "alice:" of alice:a,bob:b
)

// holdsSecret reports whether an element of a list looks like a secret.
func holdsSecret(list string) bool {
	return slices.ContainsFunc(listItem.FindAllString(list, -1), func(item string) bool {
		return isLiteral(item) && isGenerated(item) && !isIdentifier(item) && !isIdentifier(itemLabel.ReplaceAllString(item, ""))
	})
}

// isNamedSecret reports whether a key with these words names a secret and v is one.
func isNamedSecret(ws []string, v string) bool {
	word := secretWord(ws)
	if word == severalSecrets || word == longerName {
		return holdsSecret(v)
	}
	if !isLiteral(v) || repeatsKey(v, ws) {
		return false
	}
	switch word {
	case "":
		return false
	case "auth", "authorization", "credential", "credentials", "creds":
		// Such a name can also say how to authenticate: DB_AUTH=scram-sha-256.
		return !isAuthMode(v)
	case otherKey:
		return isGenerated(v) && !isIdentifier(v)
	}
	return true
}

// isPublicByDesign reports whether a match is a key that its vendor publishes in
// every browser, going by its name. Other keys with "public" in their name are
// reported: giving a secret a public name is a common way to expose it.
func isPublicByDesign(p pattern, match string, ws []string) bool {
	switch p.rule {
	case ruleGoogleAPIKey:
		return p.prefix == "AIza" && slices.Contains(ws, "public") && (slices.Contains(ws, "firebase") || slices.Contains(ws, "maps"))
	case ruleJWT:
		return (slices.Contains(ws, "anon") || slices.Contains(ws, "publishable")) && !isServiceRole(match)
	}
	return false
}

// providerOf returns the provider the first matching word names, or "".
func providerOf(ws []string) string {
	for _, w := range ws {
		if p := providerWords[w]; p != "" {
			return p
		}
	}
	return ""
}

// classOf returns the class the words name, or "".
func classOf(ws []string) finding.Class {
	switch {
	case isAWSSecretKey(ws), isAWSSessionToken(ws):
		return finding.ClassCloudKey
	case slices.Contains(ws, "refresh"), slices.Contains(ws, "bearer"), slices.Contains(ws, "session"),
		slices.ContainsFunc(ws, func(w string) bool { return strings.HasPrefix(w, "oauth") }),
		hasAll(ws, "id", "token"):
		return finding.ClassOAuthToken
	case slices.Contains(ws, "pat"), hasAll(ws, "personal", "access", "token"):
		return finding.ClassPAT
	}
	return ""
}

func isAWSSecretKey(ws []string) bool    { return hasAll(ws, "aws", "secret", "access", "key") }
func isAWSSessionToken(ws []string) bool { return hasAll(ws, "aws", "session", "token") }

func hasAll(ws []string, want ...string) bool {
	for _, w := range want {
		if !slices.Contains(ws, w) {
			return false
		}
	}
	return true
}
