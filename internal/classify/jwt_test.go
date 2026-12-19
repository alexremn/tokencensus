// SPDX-License-Identifier: Apache-2.0

package classify_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/alexremn/tokencensus/internal/classify"
)

func TestJWTTimesAreRead(t *testing.T) {
	tok := mustInspect(t, jwt(`{"iat":1790000000,"exp":1790003600.5}`), classify.Hint{})

	if want := time.Unix(1790000000, 0).UTC(); !tok.Issued.Equal(want) || tok.Issued.Location() != time.UTC {
		t.Errorf("issued %v, want %v", tok.Issued, want)
	}
	if want := time.Unix(1790003600, 0); !tok.Expires.Equal(want) {
		t.Errorf("expires %v, want %v", tok.Expires, want)
	}
}

func TestJWTTimesOutsideThisCenturyAreIgnored(t *testing.T) {
	year2000 := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC).Unix()
	year2100 := time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC).Unix()
	for claim, known := range map[string]bool{
		"0": false, "-5": false, "1e300": false, "1790000000000": false,
		fmt.Sprint(year2000 - 1): false, fmt.Sprint(year2000): true,
		fmt.Sprint(year2100): true, fmt.Sprint(year2100 + 1): false,
	} {
		tok := mustInspect(t, jwt(`{"iat":`+claim+`,"exp":`+claim+`}`), classify.Hint{})
		if tok.Expires.IsZero() == known || tok.Issued.IsZero() == known {
			t.Errorf("claim %s: expires %v, issued %v", claim, tok.Expires, tok.Issued)
		}
	}
}

func TestJWTScopesAreSortedWhateverTheirForm(t *testing.T) {
	for name, claims := range map[string]string{
		"string": `{"scope":"repo:read openid"}`,
		"array":  `{"scope":["repo:read","openid"]}`,
		"scp":    `{"scp":["repo:read","openid"]}`,
	} {
		tok := mustInspect(t, jwt(claims), classify.Hint{})
		if !slices.Equal(tok.Scopes, []string{"openid", "repo:read"}) {
			t.Errorf("%s: scopes %q", name, tok.Scopes)
		}
	}
}

func TestUnsafeJWTScopesAreDropped(t *testing.T) {
	canary := githubPAT()
	items := []string{
		`"ok:read"`, `"two words"`, `"line\nbreak"`, `"esc\u001b[31m"`, `"` + canary + `"`, `7`, `""`,
		`"` + strings.Repeat("a", 65) + `"`, `"` + body(70, alnum, 40) + `"`,
	}

	tok := mustInspect(t, jwt(`{"scope":[`+strings.Join(items, ",")+`]}`), classify.Hint{})

	if !slices.Equal(tok.Scopes, []string{"ok:read"}) {
		t.Errorf("%d scopes kept, want only ok:read", len(tok.Scopes))
	}
}

func TestAtMostTwentyJWTScopesAreKept(t *testing.T) {
	var scopes []string
	for i := range 30 {
		scopes = append(scopes, fmt.Sprintf("scope:%02d", i))
	}
	tok := mustInspect(t, jwt(`{"scope":"`+strings.Join(scopes, " ")+`"}`), classify.Hint{})
	if !slices.Equal(tok.Scopes, scopes[:20]) {
		t.Errorf("scopes %q", tok.Scopes)
	}
}

func TestAnUndecodableJWTIsStillAFindingWithoutClaims(t *testing.T) {
	for name, value := range map[string]string{
		"not base64 of json": "eyJ" + body(71, alnum, 20) + ".eyJ" + body(72, alnum, 40) + "." + body(73, alnum, 43),
		"wrong claim type":   jwt(`{"exp":"soon","scope":"openid"}`),
	} {
		tok := mustInspect(t, value, classify.Hint{})
		if tok.Rule != "jwt" || !tok.Expires.IsZero() || !tok.Issued.IsZero() || tok.Scopes != nil {
			t.Errorf("%s: %+v", name, tok)
		}
	}
}

func TestPersonalJWTClaimsAreNotRead(t *testing.T) {
	tok := mustInspect(t, jwt(`{"sub":"user-4711","email":"jane@acme.io","aud":"billing-api"}`), classify.Hint{})
	for _, claim := range []string{"4711", "jane", "acme", "billing"} {
		if strings.Contains(fmt.Sprintf("%+v", tok), claim) {
			t.Errorf("the token holds %q", claim)
		}
	}
}

func TestScopesKeepsOnlySafeNamesAndDoesNotChangeItsArgument(t *testing.T) {
	items := []string{"repo:read", "two words", "line\nbreak", githubPAT(), body(74, alnum, 40), "openid"}
	before := slices.Clone(items)

	got := classify.Scopes(items)

	if !slices.Equal(got, []string{"openid", "repo:read"}) {
		t.Errorf("%d scopes kept, want openid and repo:read", len(got))
	}
	if !slices.Equal(items, before) {
		t.Error("the argument was changed")
	}
}

func TestScopesKeepsAtMostTwentyInOrder(t *testing.T) {
	var items []string
	for i := range 30 {
		items = append(items, fmt.Sprintf("scope:%02d", 29-i))
	}
	got := classify.Scopes(items)
	if len(got) != 20 || !slices.IsSorted(got) || got[0] != "scope:00" {
		t.Errorf("%d scopes: %q", len(got), got)
	}
}
