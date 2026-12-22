// SPDX-License-Identifier: Apache-2.0

package discover_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/alexremn/tokencensus/internal/finding"
)

func TestDotenvLines(t *testing.T) {
	secret := shapeless()
	for name, tc := range map[string]struct{ line, want string }{
		"plain":            {"API_TOKEN=" + secret, "API_TOKEN"},
		"export":           {"  export API_TOKEN = " + secret, "API_TOKEN"},
		"double quotes":    {`API_TOKEN="` + secret + `" # old`, "API_TOKEN"},
		"single quotes":    {`API_TOKEN='` + secret + `'`, "API_TOKEN"},
		"inline comment":   {"API_TOKEN=" + secret + " # rotate me", "API_TOKEN"},
		"windows line end": {"API_TOKEN=" + secret + "\r", "API_TOKEN"},
		"no secret name":   {"CACHE_NAME=" + secret, ""},
		"reference":        {"API_TOKEN=${OTHER_TOKEN}", ""},
		"empty":            {"API_TOKEN=", ""},
		"empty quotes":     {`API_TOKEN=""`, ""},
		"comment":          {"# API_TOKEN=" + secret, ""},
		"no assignment":    {"API_TOKEN " + secret, ""},
	} {
		res := scanHome(t, tree{".env": "FIRST=1\n" + tc.line + "\nLAST=1"})
		got := ""
		for _, f := range res.Findings {
			got += f.Key
			if f.Line != 2 {
				t.Errorf("%s: line %d, want 2", name, f.Line)
			}
			if bare := one(t, scanHome(t, tree{".env": "API_TOKEN=" + secret})); f.Fingerprint != bare.Fingerprint {
				t.Errorf("%s: not the fingerprint of the bare value", name)
			}
		}
		if got != tc.want {
			t.Errorf("%s: got %q, want %q", name, got, tc.want)
		}
	}
}

func TestDotenvFilesAreReadInHomeAndEveryRepoDirectory(t *testing.T) {
	assertFindings(t, scanHome(t, tree{
		".env": "DB_PASSWORD=" + shapeless(), ".env.local": "AWS_SECRET_ACCESS_KEY=" + body(base64Al, 40),
		".envrc": "DB_PASSWORD=" + shapeless(), "sub/.env": "DB_PASSWORD=" + shapeless(),
	}),
		"~/.env:1 DB_PASSWORD | generic-secret | dotenv local | api_key unknown",
		"~/.env.local:1 AWS_SECRET_ACCESS_KEY | aws-secret-access-key | dotenv local | cloud_key aws",
		"~/.envrc:1 DB_PASSWORD | generic-secret | dotenv local | api_key unknown")
	assertFindings(t, scanRepo(t, tree{
		"a/b/.env":  "DATABASE_URL=postgres://app:" + shapeless() + "@db/app",
		".env.prod": "STRIPE_KEY=" + "sk_" + "live_" + body(alnum, 24),
	}),
		".env.prod:1 STRIPE_KEY | stripe-live-key | dotenv local | api_key stripe",
		"a/b/.env:1 DATABASE_URL | url-credential | dotenv local | api_key unknown")
}

func TestAnExampleFileCountsOnlyForRealTokenShapes(t *testing.T) {
	for _, suffix := range []string{"example", "sample", "template", "dist", "defaults"} {
		name := ".env." + suffix
		assertFindings(t, scanRepo(t, tree{name: "API_TOKEN=" + shapeless() + "\nGITHUB_TOKEN=ghp_" + strings.Repeat("x", 36) + "\nURL=postgres://a:" + shapeless() + "@h/"}))
		assertFindings(t, scanRepo(t, tree{name: "API_TOKEN=changeme\nGITHUB_TOKEN=" + githubPAT()}),
			name+":2 GITHUB_TOKEN | github-pat-classic | dotenv local | pat github")
	}
}

func TestTwoPrivateKeysInOneDotenvFileAreTwoCredentials(t *testing.T) {
	a, b, c, d := pemKey("\n"), pemKey("\n"), pemKey("\n"), pemKey("\n")
	res := scanRepo(t, tree{
		".env":   "A_KEY=\"" + a + "\"\nB_KEY='" + b + "'\nC=" + c + "\nexport D=" + d + "\nAPI_TOKEN=" + shapeless() + "\n",
		"x/.env": "\nOTHER=\"" + a + "\"\n",
	})
	const tool = " | private-key | dotenv local | api_key unknown"
	assertFindings(t, res, ".env:1 A_KEY"+tool, ".env:15 B_KEY"+tool, ".env:29 C"+tool, ".env:43 D"+tool,
		".env:57 API_TOKEN | generic-secret | dotenv local | api_key unknown", "x/.env:2 OTHER"+tool)
	fingerprints := map[string]bool{}
	for _, f := range res.Findings {
		fingerprints[f.Fingerprint] = true
	}
	if len(fingerprints) != 5 || res.Findings[5].Fingerprint != res.Findings[0].Fingerprint {
		t.Errorf("%d distinct fingerprints, want 5", len(fingerprints))
	}
}

func TestAQuotedDotenvValueContinuesForAtMost200Lines(t *testing.T) {
	lines := func(n int) string { return strings.Repeat("\nx", n) }
	after := "\nAPI_TOKEN=" + shapeless()
	const want = " API_TOKEN | generic-secret | dotenv local | api_key unknown"

	// Never closed: the value is its first line.
	assertFindings(t, scanHome(t, tree{".env": `A="text` + lines(300) + after}), "~/.env:302"+want)
	assertFindings(t, scanHome(t, tree{".env": `A="text` + after}), "~/.env:2"+want)
	// Closed after 200 lines: too late, and the closing line is an ordinary line.
	assertFindings(t, scanHome(t, tree{".env": `A="text` + lines(200) + "\nend\"" + after}), "~/.env:203"+want)
	// Closed in time: a token inside belongs to the value, with its own line.
	assertFindings(t, scanHome(t, tree{".env": `A="say \"x` + lines(198) + "\n" + githubPAT() + `"` + after}),
		"~/.env:200 A | github-pat-classic | dotenv local | pat github", "~/.env:201"+want)
}

func TestAWSCredentials(t *testing.T) {
	res := scanHome(t, tree{".aws/credentials": `# comment
[default]
aws_access_key_id = ` + awsKeyID() + `
aws_secret_access_key = ` + body(base64Al, 40) + `
[temporary]
aws_access_key_id=ASIA` + body(base32, 16) + `
aws_secret_access_key=` + body(base64Al, 40) + `
aws_session_token=` + body(base64Al, 300) + `
; aws_secret_access_key = ` + body(base64Al, 40) + `
[sso]
region = eu-west-1
credential_process = /opt/bin/get-credentials
`})
	const tool = " | aws-cli local | cloud_key aws"
	assertFindings(t, res,
		"~/.aws/credentials:3 [default].aws_access_key_id | aws-access-key-id"+tool,
		"~/.aws/credentials:4 [default].aws_secret_access_key | aws-secret-access-key"+tool,
		"~/.aws/credentials:6 [temporary].aws_access_key_id | aws-temporary-access-key-id"+tool,
		"~/.aws/credentials:7 [temporary].aws_secret_access_key | aws-temporary-secret-access-key"+tool,
		"~/.aws/credentials:8 [temporary].aws_session_token | aws-session-token"+tool)
	static, temporary, session := res.Findings[1], res.Findings[3], res.Findings[4]
	if static.Base != 4 || static.Why != "static cloud key" {
		t.Errorf("static key: base %d, why %s", static.Base, static.Why)
	}
	if temporary.Base != 2 || temporary.Why != "secret key of temporary STS credentials" {
		t.Errorf("temporary key: base %d, why %s", temporary.Base, temporary.Why)
	}
	if session.Base != 2 || session.Title != "AWS session token" || session.Why != "temporary STS credentials" {
		t.Errorf("session token: base %d, title %s, why %s", session.Base, session.Title, session.Why)
	}
}

func clientCertificate(t *testing.T, from, to time.Time) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "me"}, NotBefore: from, NotAfter: to}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestKubeconfig(t *testing.T) {
	from, to := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
	res := scanHome(t, tree{".kube/config": `apiVersion: v1
kind: Config
clusters:
- name: prod
  cluster: {server: "https://k8s.example", certificate-authority-data: ` + body(base64Al, 100) + `}
users:
- name: admin
  user:
    client-certificate-data: ` + clientCertificate(t, from, to) + `
    client-key-data: ` + body(base64Al, 300) + `
- name: ci
  user: {token: ` + shapeless() + `}
- name: sa
  user:
    token: ` + jwt(`{"exp":1796083200}`) + `
- name: basic
  user: {username: root, password: "short pw"}
- name: numeric
  user: {password: 1234567890}
- name: oidc
  user:
    auth-provider:
      name: oidc
      config:
        client-id: kubernetes
        client-secret: ` + shapeless() + `
        id-token: ` + jwt(`{"exp":1796083200}`) + `
        refresh-token: ` + shapeless() + `
- name: eks
  user:
    exec:
      command: aws
      args: [eks, get-token]
      env:
      - name: AWS_PROFILE
        value: production-account
      - name: AWS_SECRET_ACCESS_KEY
        value: ` + body(base64Al, 40) + `
- name: files
  user: {tokenFile: /var/run/token, client-key: /home/me/client.key}
- name: redacted
  user: {token: REDACTED, client-key-data: DATA+OMITTED}
- name: empty
  user: {token: ""}
- name: none
`})
	const path, kube = "~/.kube/config:", " | kubectl local | kube_static kubernetes"
	assertFindings(t, res,
		path+"10 users[admin].client-key-data | kube-client-key"+kube,
		path+"12 users[ci].token | kube-static-token"+kube,
		path+"15 users[sa].token | kube-static-token"+kube,
		path+"17 users[basic].password | kube-basic-password"+kube,
		path+"19 users[numeric].password | kube-basic-password"+kube,
		path+"26 users[oidc].auth-provider.config.client-secret | generic-secret | kubectl local | api_key kubernetes",
		path+"27 users[oidc].auth-provider.config.id-token | jwt | kubectl local | oauth_token kubernetes",
		path+"28 users[oidc].auth-provider.config.refresh-token | generic-secret | kubectl local | oauth_token kubernetes",
		path+"38 users[eks].exec.env.AWS_SECRET_ACCESS_KEY | aws-secret-access-key | kubectl local | cloud_key aws")
	if len(res.Findings) != 9 {
		t.FailNow()
	}
	key, token, sa, password, id := res.Findings[0], res.Findings[1], res.Findings[2], res.Findings[3], res.Findings[6]
	if !key.Expires.Equal(to) || !key.Issued.Equal(from) {
		t.Errorf("client key: expires %s, issued %s", key.Expires, key.Issued)
	}
	if !token.Expires.IsZero() || sa.Expires.Unix() != 1796083200 || sa.Prefix != "eyJ" || id.Expires.Unix() != 1796083200 {
		t.Errorf("tokens expire %s, %s (prefix %s), %s", token.Expires, sa.Expires, sa.Prefix, id.Expires)
	}
	for _, tc := range []struct {
		f          finding.Finding
		title, why string
	}{
		{key, "Kubernetes client private key", "static client-certificate key"},
		{token, "Kubernetes static bearer token", "static cluster credential, not an exec plugin"},
		{sa, "Kubernetes static bearer token", "static cluster credential, not an exec plugin"},
		{password, "Kubernetes basic-auth password", "static cluster password"},
	} {
		if tc.f.Base != 4 || tc.f.Title != tc.title || tc.f.Why != tc.why {
			t.Errorf("%s: base %d, title %s, why %s", tc.f.Key, tc.f.Base, tc.f.Title, tc.f.Why)
		}
	}
}

func TestAWrappedKubeClientKeyIsOneCredentialWhateverItsCertificate(t *testing.T) {
	key := body(base64Al, 128)
	user := func(fields string) string { return "users:\n- name: a\n  user:\n" + fields }
	flat := one(t, scanHome(t, tree{".kube/config": user("    client-key-data: " + key + "\n    client-certificate-data: '%%%'")}))
	wrapped := one(t, scanHome(t, tree{".kube/config": user("    client-certificate-data: " + base64.StdEncoding.EncodeToString([]byte("no pem")) +
		"\n    client-key-data: |\n      " + key[:64] + "\n      " + key[64:] + "\n")}))
	if flat.Fingerprint != wrapped.Fingerprint || !flat.Expires.IsZero() || !wrapped.Expires.IsZero() {
		t.Errorf("fingerprints equal: %t, expiries %s, %s", flat.Fingerprint == wrapped.Fingerprint, flat.Expires, wrapped.Expires)
	}
}

func TestNpmrc(t *testing.T) {
	files := tree{".npmrc": `registry=https://me:` + shapeless() + `@npm.example/
; comment = x
//registry.npmjs.org/:_authToken=npm_` + body(alnum, 36) + `
//npm.example/:_authToken = ` + shapeless() + `
//other.example/:_authToken=${NPM_TOKEN}
//old.example/:_password="` + shapeless() + `"
_auth=` + body(alnum, 30) + `==
always-auth=true
`}
	want := func(path string) []string {
		return []string{
			path + ":1 registry | url-credential | npm local | api_key unknown",
			path + ":3 //registry.npmjs.org/:_authToken | npm-token | npm local | pat npm",
			path + ":4 //npm.example/:_authToken | generic-secret | npm local | api_key unknown",
			path + ":6 //old.example/:_password | generic-secret | npm local | api_key unknown",
			path + ":7 _auth | generic-secret | npm local | api_key unknown",
		}
	}
	assertFindings(t, scanHome(t, files), want("~/.npmrc")...)
	assertFindings(t, scanRepo(t, tree{"web/.npmrc": files[".npmrc"]}), want("web/.npmrc")...)
}

func TestPypirc(t *testing.T) {
	assertFindings(t, scanHome(t, tree{".pypirc": `[distutils]
index-servers =
    pypi
    private
[pypi]
username = __token__
password = pypi-` + "AgEIcHlwaS5vcmc" + body(alnum, 60) + `
[private]
repository: https://pypi.example/
password: ` + shapeless() + `
`}),
		"~/.pypirc:7 [pypi].password | pypi-token | pypi local | pat pypi",
		"~/.pypirc:10 [private].password | generic-secret | pypi local | api_key unknown")
}

func TestNetrc(t *testing.T) {
	res := scanHome(t, tree{".netrc": `# machine old password ` + shapeless() + `
machine api.github.com login me password ` + shapeless() + `
machine registry.npmjs.org
  login me
  password "with \" space ` + shapeless() + `"
machine github.com login ` + githubPAT() + ` password x-oauth-basic
macdef init
password ` + shapeless() + `
machine hidden.example password ` + shapeless() + `

machine git.example account ` + githubPAT() + ` password ` + githubPAT() + `
default login anonymous password me@example.com
machine last.example password`})
	const path = "~/.netrc:"
	assertFindings(t, res,
		path+"2 machine api.github.com.password | netrc-password | netrc local | api_key github",
		path+"5 machine registry.npmjs.org.password | netrc-password | netrc local | api_key npm",
		path+"6 machine github.com.login | github-pat-classic | netrc local | pat github",
		path+"6 machine github.com.password | netrc-password | netrc local | api_key github",
		path+"11 machine git.example.account | github-pat-classic | netrc local | pat github",
		path+"11 machine git.example.password | github-pat-classic | netrc local | pat github")
	if f := res.Findings[0]; f.Base != 3 || f.Title != ".netrc password" || f.Why != "static password or token for a network host" {
		t.Errorf("base %d, title %s, why %s", f.Base, f.Title, f.Why)
	}
	assertFindings(t, scanHome(t, tree{".netrc": "default login me password " + shapeless()}),
		"~/.netrc:1 default.password | netrc-password | netrc local | api_key unknown")
}
