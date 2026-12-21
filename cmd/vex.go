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
		Long: `Write the VEX document the API builds for a project, unchanged: --project's last
finished analysis, or the one --analysis names. Without --project, the analysis the last
analyze started. It waits until the analysis's results are stored, and names on stderr the
analysis the document describes.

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
			client := api.New(s.URL, s.Token)
			if analysis == "" {
				if analysis, err = lastFinishedAnalysis(cmd, client, s.OrganizationID, project); err != nil {
					return err
				}
			}
			// The API stores an analysis's vulnerabilities a few seconds after it ends.
			target := session.Analysis{ProjectID: project, AnalysisID: analysis}
			ended, err := endedAnalysis(cmd, client, s.OrganizationID, target)
			if err != nil {
				return err
			}
			waitForExceptions(cmd, client, s.OrganizationID, project, ended)
			doc, err := client.VEX(cmd.Context(), s.OrganizationID, project, analysis, format)
			if err != nil {
				return fmt.Errorf("reading the VEX of project %s: %w", project, err)
			}
			fmt.Fprintf(cmd.ErrOrStderr(), "VEX of analysis %s\n", analysis)
			_, err = cmd.OutOrStdout().Write(doc)
			return err
		},
	}
	cmd.Flags().StringVar(&project, "project", "", "project id (default: the last analyze's)")
	cmd.Flags().StringVar(&analysis, "analysis", "", "analysis id (default: the project's current analysis)")
	cmd.Flags().StringVar(&format, "format", "openvex", "VEX format: "+strings.Join(vexFormats, ", "))
	return cmd
}

// lastFinishedAnalysis is the project's newest finished analysis. It warns on stderr when a newer
// one has not finished, since the VEX then does not describe it.
func lastFinishedAnalysis(cmd *cobra.Command, client *api.Client, org, project string) (string, error) {
	analyses, err := client.Analyses(cmd.Context(), org, project)
	if err != nil {
		return "", fmt.Errorf("listing the analyses of project %s: %w", project, err)
	}
	// Newest first, whatever order the API lists them in; the dates are RFC 3339.
	slices.SortStableFunc(analyses, func(a, b api.AnalysisSummary) int { return strings.Compare(b.CreatedOn, a.CreatedOn) })
	for i, a := range analyses {
		if !finished(a.Status) {
			continue
		}
		if i > 0 {
			newest := analyses[0]
			fmt.Fprintf(cmd.ErrOrStderr(), "Warning: analysis %s is %s, so this VEX describes analysis %s, the last that finished\n", newest.ID, newest.Status, a.ID)
		}
		return a.ID, nil
	}
	return "", fmt.Errorf("project %s has no finished analysis", project)
}
