// SPDX-License-Identifier: Apache-2.0

package main

import (
	"github.com/spf13/cobra"

	"github.com/alexremn/tokencensus/internal/finding"
	"github.com/alexremn/tokencensus/internal/render"
)

func newScanCmd(e env) *cobra.Command {
	var output, export string
	cmd := &cobra.Command{
		Use:   "scan",
		Short: "List the credentials found, scored by rotation urgency",
		Args:  noArguments,
	}
	sources := addSourceFlags(cmd)
	addIgnoreFlag(cmd, sources)
	cmd.Flags().StringVarP(&output, "output", "o", "human", "output `format`: human, json, markdown or sarif")
	cmd.Flags().StringVar(&export, "keyspan-export", "", "also write the credentials to `file`, for \"keyspan ingest gitleaks\"")
	cmd.RunE = func(*cobra.Command, []string) error {
		if err := requireOneOf("--output", output, []string{"human", "json", "markdown", "sarif"}); err != nil {
			return err
		}
		o, err := resolveSources(sources, e)
		if err != nil {
			return err
		}
		if !cmd.Flags().Changed("keyspan-export") {
			return writeScan(output, scanReport(o, sources.providers, e), e)
		}
		// Before the scan and the report: a bad path must not cost a scan.
		file, err := createExport(export, o.Repos)
		if err != nil {
			return err
		}
		defer file.discard()
		r := scanReport(o, sources.providers, e)
		if err := file.write(r); err != nil {
			return err
		}
		return writeScan(output, r, e)
	}
	return cmd
}

func writeScan(format string, r finding.Report, e env) error {
	switch format {
	case "json":
		return render.JSON(e.stdout, r)
	case "markdown":
		return render.Markdown(e.stdout, r)
	case "sarif":
		return render.SARIF(e.stdout, r)
	}
	return render.Human(e.stdout, r, e.color)
}
