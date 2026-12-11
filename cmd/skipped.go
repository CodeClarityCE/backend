package cmd

import (
	"fmt"
	"io"
	"strings"
	"unicode"

	"codeclarity.io/internal/api"
)

const (
	// maxSkippedShown is how many skipped folders a warning lists.
	maxSkippedShown = 20
	// maxShownLength is how many characters of a folder's name or reason a warning shows.
	maxShownLength = 200
)

// warnSkipped lists the folders an analysis skipped, so its results are not taken as complete.
func warnSkipped(w io.Writer, analysis api.Analysis) {
	skipped := analysis.SkippedFolders()
	if len(skipped) == 0 {
		return
	}
	fmt.Fprintf(w, "Warning: analysis %s is incomplete, %s skipped:\n", analysis.ID, folders(len(skipped)))
	for _, folder := range skipped[:min(len(skipped), maxSkippedShown)] {
		fmt.Fprintf(w, "  - %s: %s\n", printable(folder.Path), printable(folder.Reason))
	}
	if more := len(skipped) - maxSkippedShown; more > 0 {
		fmt.Fprintf(w, "  and %d more\n", more)
	}
}

// folders says how many folders were, such as "1 folder was".
func folders(n int) string {
	if n == 1 {
		return "1 folder was"
	}
	return fmt.Sprintf("%d folders were", n)
}

// printable makes text from the analysed repository safe for a terminal and a CI log: letters,
// digits and common path characters stay, anything else becomes a question mark.
func printable(text string) string {
	shown := []rune(text)
	cut := len(shown) > maxShownLength
	if cut {
		shown = shown[:maxShownLength]
	}
	for i, r := range shown {
		if !unicode.In(r, unicode.L, unicode.M, unicode.Nd) && !strings.ContainsRune(" _.,@/~+:!*'()-", r) {
			shown[i] = '?'
		}
	}
	if cut {
		return string(shown) + "..."
	}
	return string(shown)
}
