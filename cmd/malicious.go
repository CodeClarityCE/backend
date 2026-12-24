package cmd

import (
	"fmt"
	"io"
	"net/http"

	"github.com/spf13/cobra"

	"codeclarity.io/internal/api"
	"codeclarity.io/internal/session"
)

// maxMaliciousShown is how many malicious packages a warning lists.
const maxMaliciousShown = 20

// readMalicious reads the known malicious packages of an analysis and names them on stderr.
// It returns nil, with a warning, for an instance that predates them.
func readMalicious(cmd *cobra.Command, client *api.Client, org string, target session.Analysis, workspace string) ([]api.MaliciousPackage, error) {
	malicious, err := client.MaliciousPackages(cmd.Context(), org, target.ProjectID, target.AnalysisID, workspace)
	// The analysis's findings were just read, so a 404 means the instance has no such route.
	if api.IsStatus(err, http.StatusNotFound) {
		fmt.Fprintln(cmd.ErrOrStderr(), "Warning: this instance does not report known malicious packages, so they are not checked.")
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading the malicious packages of analysis %s: %w", target.AnalysisID, err)
	}
	warnMalicious(cmd.ErrOrStderr(), malicious)
	return malicious, nil
}

func warnMalicious(w io.Writer, malicious []api.MaliciousPackage) {
	if len(malicious) == 0 {
		return
	}
	fmt.Fprintln(w, "Warning: known malicious packages found:")
	for _, m := range malicious[:min(len(malicious), maxMaliciousShown)] {
		fmt.Fprintf(w, "  - %s@%s: %s\n", printable(m.Package), printable(m.Version), printable(m.Advisory))
	}
	if more := len(malicious) - maxMaliciousShown; more > 0 {
		fmt.Fprintf(w, "  and %d more\n", more)
	}
}
