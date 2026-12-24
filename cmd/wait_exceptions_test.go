package cmd

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

const analysisRoute = "/projects/project-1/analyses/analysis-1"

// shortExceptionsWait makes the wait for exceptions run out within milliseconds.
func shortExceptionsWait(t *testing.T) {
	t.Helper()
	old := exceptionsTimeout
	exceptionsTimeout = 30 * time.Millisecond
	t.Cleanup(func() { exceptionsTimeout = old })
}

func TestAnalyzeWaitsForExceptionsToApply(t *testing.T) {
	api := newFakeAPI(t)
	api.statuses = []string{"started", "completed"}
	api.applied = []bool{false, false, true}
	loggedIn(t, api, goodToken)

	got := run(t, "analyze", project(t))

	if got.code != 0 || strings.Contains(got.stderr, "Warning") {
		t.Fatalf("got %+v", got)
	}
	if n := api.count("GET", analysisRoute); n != 4 {
		t.Fatalf("read the analysis %d times, want 4", n)
	}
}

func TestResultsWaitForExceptionsBeforeReadingFindings(t *testing.T) {
	api := newFakeAPI(t)
	api.applied = []bool{false, false, true}
	loggedIn(t, api, readToken)

	got := run(t, "results", "--project", "project-1", "--analysis", "analysis-1")

	if got.code != 0 || strings.Contains(got.stderr, "Warning") {
		t.Fatalf("got %+v", got)
	}
	if n := api.count("GET", analysisRoute); n != 3 {
		t.Fatalf("read the analysis %d times, want 3", n)
	}
	read := false
	for _, request := range api.requests {
		read = read || strings.HasSuffix(request, "/vulnerabilities")
		if read && strings.HasSuffix(request, analysisRoute) {
			t.Fatalf("read the findings before the last wait: %v", api.requests)
		}
	}
	if !read {
		t.Fatalf("did not read the findings: %v", api.requests)
	}
}

func TestAnAPIWithoutExceptionsAppliedIsNotWaitedFor(t *testing.T) {
	api := newFakeAPI(t)
	loggedIn(t, api, goodToken)

	analyzed := run(t, "analyze", project(t))
	printed := run(t, "results")

	if analyzed.code != 0 || printed.code != 0 || strings.Contains(analyzed.stderr+printed.stderr, "xceptions") {
		t.Fatalf("analyze %+v, results %+v", analyzed, printed)
	}
	// One read by each command.
	if n := api.count("GET", analysisRoute); n != 2 {
		t.Fatalf("read the analysis %d times, want 2", n)
	}
}

func TestAnalyzeSucceedsWithAWarningWhenExceptionsDoNotApplyInTime(t *testing.T) {
	api := newFakeAPI(t)
	api.applied = []bool{false}
	loggedIn(t, api, goodToken)
	shortExceptionsWait(t)

	got := run(t, "analyze", project(t))

	var printed map[string]string
	if err := json.Unmarshal([]byte(got.stdout), &printed); err != nil || got.code != 0 || printed["status"] != "completed" {
		t.Fatalf("got %+v (%v)", got, err)
	}
	if !strings.Contains(got.stderr, "Warning: ") || !strings.Contains(got.stderr, "excepted vulnerabilities may still be counted") {
		t.Fatalf("stderr %q", got.stderr)
	}
}

func TestResultsReadTheFindingsWithAWarningWhenExceptionsDoNotApplyInTime(t *testing.T) {
	for _, format := range []string{"json", "sarif", "cyclonedx"} {
		t.Run(format, func(t *testing.T) {
			api := newFakeAPI(t)
			api.applied = []bool{false}
			api.sbom = map[string][]map[string]any{".": {}}
			api.findings = []map[string]any{finding("CVE-2024-0001", "HIGH", 7.5, "lodash", "4.17.20")}
			loggedIn(t, api, readToken)
			shortExceptionsWait(t)

			got := run(t, "results", "--project", "project-1", "--analysis", "analysis-1",
				"--format", format, "--manifest", "package-lock.json", "--fail-on", "high")

			// The finding fails the run, not the wait.
			if got.code != exitFindings || !strings.Contains(got.stderr, "excepted vulnerabilities may still be counted") {
				t.Fatalf("got %+v", got)
			}
			if !json.Valid([]byte(got.stdout)) || strings.Contains(got.stdout, "Warning") {
				t.Fatalf("stdout is not only the report: %s", got.stdout)
			}
		})
	}
}

func TestAnSBOMAloneIsNotHeldBackByExceptions(t *testing.T) {
	api := newFakeAPI(t)
	api.applied = []bool{false}
	api.sbom = map[string][]map[string]any{".": {}}
	loggedIn(t, api, readToken)

	got := run(t, "results", "--project", "project-1", "--analysis", "analysis-1", "--format", "cyclonedx")

	if got.code != 0 || strings.Contains(got.stderr, "Warning") || api.count("GET", analysisRoute) != 1 {
		t.Fatalf("got %+v", got)
	}
}

func TestAFailedAnalysisIsNotWaitedFor(t *testing.T) {
	api := newFakeAPI(t)
	api.statuses = []string{"started", "failed"}
	api.applied = []bool{false}
	loggedIn(t, api, goodToken)

	analyzed := run(t, "analyze", project(t))
	printed := run(t, "results")

	if analyzed.code != 1 || printed.code != 1 || strings.Contains(analyzed.stderr+printed.stderr, "xceptions") {
		t.Fatalf("analyze %+v, results %+v", analyzed, printed)
	}
	if n := api.count("GET", analysisRoute); n != 3 {
		t.Fatalf("read the analysis %d times, want 3", n)
	}
}

func TestReadsThatMayRecoverAreTriedAgain(t *testing.T) {
	api := newFakeAPI(t)
	api.applied = []bool{false, true}
	api.failedReads = []int{502, 429, 408, 503}
	loggedIn(t, api, goodToken)

	got := run(t, "analyze", project(t))

	if got.code != 0 || strings.Contains(got.stderr, "Warning") || api.count("GET", analysisRoute) != 6 {
		t.Fatalf("got %+v", got)
	}
}

func TestARefusedReadEndsTheWaitForExceptionsAtOnce(t *testing.T) {
	for _, status := range []int{401, 403, 404} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			api := newFakeAPI(t)
			api.applied = []bool{false, true}
			api.failedReads = []int{status}
			loggedIn(t, api, goodToken)

			got := run(t, "analyze", project(t))

			// The analysis did succeed.
			if got.code != 0 || !strings.Contains(got.stdout, `"status":"completed"`) {
				t.Fatalf("got %+v", got)
			}
			wantReadWarning(t, got, fmt.Sprintf("HTTP %d", status))
			if n := api.count("GET", analysisRoute); n != 2 {
				t.Fatalf("read the analysis %d times, want 2", n)
			}
		})
	}
}

func TestResultsFailWithTheRealErrorWhenTheTokenIsRefused(t *testing.T) {
	api := newFakeAPI(t)
	api.applied = []bool{false}
	api.failedReads = []int{401}
	loggedIn(t, api, readToken)

	got := run(t, "results", "--project", "project-1", "--analysis", "analysis-1")

	if got.code != 1 || got.stdout != "" || !strings.Contains(got.stderr, "Error: reading the findings of analysis analysis-1: Not authenticated (HTTP 401") {
		t.Fatalf("got %+v", got)
	}
	wantReadWarning(t, got, "HTTP 401")
	if n := api.count("GET", analysisRoute); n != 2 {
		t.Fatalf("read the analysis %d times, want 2", n)
	}
}

func TestTheWarningNamesTheLastFailedReadWhenTimeRunsOut(t *testing.T) {
	api := newFakeAPI(t)
	api.applied = []bool{false}
	api.failedReads = slices.Repeat([]int{502}, 1000)
	loggedIn(t, api, goodToken)
	shortExceptionsWait(t)

	got := run(t, "analyze", project(t))

	if got.code != 0 {
		t.Fatalf("got %+v", got)
	}
	wantReadWarning(t, got, "HTTP 502")
}

func TestAReadThatHangsIsCutOffAtTheLimit(t *testing.T) {
	api := newFakeAPI(t)
	api.applied = []bool{false}
	api.failedReads = []int{noAnswer}
	loggedIn(t, api, goodToken)
	shortExceptionsWait(t)
	start := time.Now()

	got := run(t, "analyze", project(t))

	if took := time.Since(start); got.code != 0 || took > 10*time.Second {
		t.Fatalf("got %+v after %s", got, took)
	}
	wantReadWarning(t, got, "deadline exceeded")
	if n := api.count("GET", analysisRoute); n != 2 {
		t.Fatalf("read the analysis %d times, want 2", n)
	}
}

// wantReadWarning checks that stderr blames the failed read, not the exceptions, and hides the token.
func wantReadWarning(t *testing.T, got result, cause string) {
	t.Helper()
	if !strings.Contains(got.stderr, "Warning: could not read whether exceptions apply") || !strings.Contains(got.stderr, cause) ||
		strings.Contains(got.stderr, "do not apply") {
		t.Fatalf("stderr %q does not name %s", got.stderr, cause)
	}
	if strings.Contains(got.stderr, goodToken) || strings.Contains(got.stderr, readToken) {
		t.Fatalf("stderr shows the token: %q", got.stderr)
	}
}
