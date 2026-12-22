// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"

	"github.com/spf13/cobra"

	"github.com/alexremn/tokencensus/internal/finding"
	"github.com/alexremn/tokencensus/internal/render"
	"github.com/alexremn/tokencensus/internal/score"
)

func newCheckCmd(e env) *cobra.Command {
	var policy finding.Policy
	var failOn string
	cmd := &cobra.Command{
		Use:   "check",
		Short: "Exit with code 2 when a credential breaks the policy",
		Args:  noArguments,
	}
	sources := addSourceFlags(cmd)
	addIgnoreFlag(cmd, sources)
	cmd.Flags().StringVar(&failOn, "fail-on", "high", "lowest `severity` that fails: critical, high or medium")
	cmd.Flags().IntVar(&policy.MaxAgeDays, "max-age", 0, "fail on credentials older than this many `days`; 0 is no limit")
	cmd.Flags().BoolVar(&policy.FailWorldReadable, "fail-world-readable", false, "fail on credential files that every user can read")
	cmd.RunE = func(*cobra.Command, []string) error {
		var ok bool
		if policy.FailOn, ok = score.ParseFailOn(failOn); !ok {
			return errors.New("--fail-on must be one of: critical, high, medium")
		}
		if policy.MaxAgeDays < 0 {
			return errors.New("--max-age must be a number of days, 0 or more")
		}
		o, err := resolveSources(sources, e)
		if err != nil {
			return err
		}
		verdict := score.Evaluate(scanReport(o, sources.providers, e), policy)
		if err := render.Check(e.stdout, verdict, e.color); err != nil {
			return err
		}
		if len(verdict.Violations) > 0 {
			return errViolations
		}
		return nil
	}
	return cmd
}
