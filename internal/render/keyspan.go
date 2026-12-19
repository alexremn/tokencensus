// SPDX-License-Identifier: Apache-2.0

package render

import (
	"fmt"
	"io"

	"github.com/alexremn/tokencensus/internal/finding"
)

// keyspanRecord is a gitleaks report record as `keyspan ingest gitleaks` reads
// it. Secret never holds a value: it holds the salted fingerprint behind a
// fixed tag, so that keyspan links the places where one credential was found.
type keyspanRecord struct {
	RuleID      string `json:"RuleID"`
	File        string `json:"File"`
	StartLine   int    `json:"StartLine"`
	Commit      string `json:"Commit"`
	Fingerprint string `json:"Fingerprint"`
	Secret      string `json:"Secret,omitempty"`
}

// Keyspan writes the credential findings as a gitleaks-format JSON array.
func Keyspan(w io.Writer, r finding.Report) error {
	records := []keyspanRecord{}
	used := map[string]int{}
	for _, f := range r.Findings {
		if f.Kind != finding.KindCredential {
			continue
		}
		record := keyspanRecord{
			RuleID:      f.Rule,
			File:        f.Path,
			StartLine:   f.Line,
			Fingerprint: uniqueFingerprint(f, used),
		}
		if f.Fingerprint != "" {
			record.Secret = "tokencensus-fp:" + f.Fingerprint
		}
		records = append(records, record)
	}
	return writeJSON(w, records)
}

// uniqueFingerprint identifies the finding by its place. keyspan merges records
// with the same fingerprint, so a repeat gets a number: two keys on one line can
// be redacted to the same name, and a name can hold the separator.
func uniqueFingerprint(f finding.Finding, used map[string]int) string {
	place := fmt.Sprintf("tokencensus:%s:%s:%d:%s", f.Path, f.Rule, f.Line, f.Key)
	id := place
	for used[id] > 0 {
		used[place]++ // the next repeat goes on from here: the cost stays linear
		id = fmt.Sprintf("%s#%d", place, used[place])
	}
	used[id]++
	return id
}
