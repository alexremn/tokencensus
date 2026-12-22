// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/alexremn/tokencensus/internal/finding"
	"github.com/alexremn/tokencensus/internal/render"
	"github.com/alexremn/tokencensus/internal/score"
)

func newTriageCmd(e env) *cobra.Command {
	var incident, since, output string
	cmd := &cobra.Command{
		Use:   "triage",
		Short: "Print a rotation checklist for an incident, most urgent first",
		Args:  noArguments,
	}
	sources := addSourceFlags(cmd)
	cmd.Flags().StringVar(&incident, "incident", "all", "incident `preset`: "+strings.Join(score.Presets(), ", "))
	cmd.Flags().StringVar(&since, "since", "", "how long ago the incident began, such as 72h or 7d; marks what was not rewritten since")
	cmd.Flags().StringVarP(&output, "output", "o", "human", "output `format`: human, markdown or json")
	cmd.RunE = func(*cobra.Command, []string) error {
		if err := requireOneOf("--output", output, []string{"human", "markdown", "json"}); err != nil {
			return err
		}
		if err := requireOneOf("--incident", incident, score.Presets()); err != nil {
			return err
		}
		var window time.Duration
		if cmd.Flags().Changed("since") {
			var ok bool
			if window, ok = parseSince(since); !ok {
				return errors.New("--since must be a positive duration, such as 72h or 7d")
			}
		}
		o, err := resolveSources(sources, e)
		if err != nil {
			return err
		}
		o.NoIgnore = true
		o.CI = o.CI || score.PresetNeedsCI(incident)
		t, _ := score.Triage(scanReport(o, sources.providers, e), incident, window)
		return writeTriage(output, t, e)
	}
	return cmd
}

func writeTriage(format string, t finding.Triage, e env) error {
	switch format {
	case "markdown":
		return render.TriageMarkdown(e.stdout, t)
	case "json":
		return render.TriageJSON(e.stdout, t)
	}
	return render.TriageHuman(e.stdout, t, e.color)
}

// parseSince reads a positive Go duration or a whole number of days ("7d").
func parseSince(s string) (time.Duration, bool) {
	const day = 24 * time.Hour
	if number, ok := strings.CutSuffix(s, "d"); ok {
		days, err := strconv.ParseInt(number, 10, 64)
		if err != nil || days > math.MaxInt64/int64(day) {
			return 0, false
		}
		return time.Duration(days) * day, days > 0
	}
	d, err := time.ParseDuration(s)
	return d, err == nil && d > 0
}
