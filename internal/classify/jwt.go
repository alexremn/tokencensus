// SPDX-License-Identifier: Apache-2.0

package classify

import (
	"encoding/base64"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"time"
)

const maxScopes = 20

var (
	safeScope   = regexp.MustCompile(`^[A-Za-z0-9_.:/*-]{1,64}$`)
	minJWTClaim = float64(time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC).Unix())
	maxJWTClaim = float64(time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC).Unix())
)

// jwtClaims reads the non-secret claims of a JWT. Other claims are personal
// data or free text and are never looked at. Any failure gives no claims.
func jwtClaims(token string) (expires, issued time.Time, scopes []string) {
	var claims struct {
		Exp   *float64 `json:"exp"`
		Iat   *float64 `json:"iat"`
		Scope any      `json:"scope"`
		Scp   any      `json:"scp"`
	}
	if !decodeClaims(token, &claims) {
		return time.Time{}, time.Time{}, nil
	}
	if claims.Scope == nil {
		claims.Scope = claims.Scp
	}
	return claimTime(claims.Exp), claimTime(claims.Iat), Scopes(scopeItems(claims.Scope))
}

// isServiceRole reports whether a Supabase key is the one that bypasses row-level
// security. The claim is only compared, never shown or kept.
func isServiceRole(token string) bool {
	var claims struct {
		Role string `json:"role"`
	}
	return decodeClaims(token, &claims) && claims.Role == "service_role"
}

func decodeClaims(token string, claims any) bool {
	payload, err := base64.RawURLEncoding.DecodeString(strings.Split(token, ".")[1])
	return err == nil && json.Unmarshal(payload, claims) == nil
}

func claimTime(seconds *float64) time.Time {
	if seconds == nil || *seconds < minJWTClaim || *seconds > maxJWTClaim {
		return time.Time{}
	}
	return time.Unix(int64(*seconds), 0).UTC()
}

// scopeItems returns the strings of a scope claim, which is one string separated
// by spaces or an array.
func scopeItems(claim any) []string {
	var items []string
	switch c := claim.(type) {
	case string:
		items = strings.Fields(c)
	case []any:
		for _, item := range c {
			if s, ok := item.(string); ok {
				items = append(items, s)
			}
		}
	}
	return items
}

// Scopes returns the scope names that cannot carry a secret or markup, sorted,
// at most 20. Every scope that is shown, from a JWT or a file, passes through it.
func Scopes(items []string) []string {
	safe := slices.DeleteFunc(slices.Clone(items), func(s string) bool {
		return !safeScope.MatchString(s) || Label(s) != s
	})
	slices.Sort(safe)
	return safe[:min(len(safe), maxScopes)]
}
