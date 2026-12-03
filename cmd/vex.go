package cmd

import (
	"fmt"
	"slices"
	"strings"

	"codeclarity.io/internal/api"
	"codeclarity.io/internal/session"
	"github.com/spf13/cobra"
)

// vexFormats are the VEX formats the API writes; a copy of VexFormat in the API's vex.types.ts.
var vexFormats = []string{"openvex", "cyclonedx"}

func newVEXCmd() *cobra.Command {
	var project, analysis, format string
	cmd := &cobra.Command{
		Use:   "vex",
		Short: "Write the VEX document of an analysis",
		Long: `Write the VEX document the API builds for a project, unchanged: --project's current
analysis, or the one --analysis names. Without --project, the analysis the last analyze
started.

  codeclarity vex --project <project id> --format openvex > shop.openvex.json
  codeclarity vex --project <project id> --format cyclonedx > shop.cyclonedx.json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !slices.Contains(vexFormats, format) {
				return fmt.Errorf("unknown --format %q: use %s", format, strings.Join(vexFormats, ", "))
			}
			if project == "" && analysis != "" {
				return fmt.Errorf("--analysis needs --project")
			}
			s, err := session.Load()
			if err != nil {
				return err
			}
			if project == "" {
				last, err := session.LastAnalysis()
				if err != nil {
					return fmt.Errorf("pass --project: %w", err)
				}
				project, analysis = last.ProjectID, last.AnalysisID
			}
			doc, err := api.New(s.URL, s.Token).VEX(cmd.Context(), s.OrganizationID, project, analysis, format)
			if err != nil {
				return fmt.Errorf("reading the VEX of project %s: %w", project, err)
			}
			_, err = cmd.OutOrStdout().Write(doc)
			return err
		},
	}
	cmd.Flags().StringVar(&project, "project", "", "project id (default: the last analyze's)")
	cmd.Flags().StringVar(&analysis, "analysis", "", "analysis id (default: the project's current analysis)")
	cmd.Flags().StringVar(&format, "format", "openvex", "VEX format: "+strings.Join(vexFormats, ", "))
	return cmd
}
