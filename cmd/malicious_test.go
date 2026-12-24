package cmd

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func malicious(advisory, dependency, version string) map[string]any {
	return map[string]any{"AdvisoryId": advisory, "AffectedDependency": dependency, "AffectedVersion": version, "DirectDependency": true, "Details": "long text"}
}

var namedResults = []string{"results", "--project", "project-1", "--analysis", "analysis-1"}

func TestResultsListMaliciousPackagesApartFromTheFindings(t *testing.T) {
	api := newFakeAPI(t)
	api.malicious = []map[string]any{malicious("MAL-2025-1", "evil", "1.0.0")}
	loggedIn(t, api, readToken)

	got := run(t, namedResults...)

	var report struct {
		Findings  []any            `json:"findings"`
		Malicious []map[string]any `json:"malicious_packages"`
	}
	if err := json.Unmarshal([]byte(got.stdout), &report); err != nil || got.code != 0 {
		t.Fatalf("%v, got %+v", err, got)
	}
	want := map[string]any{"advisory": "MAL-2025-1", "package": "evil", "version": "1.0.0", "direct": true}
	if len(report.Findings) != 0 || len(report.Malicious) != 1 || fmt.Sprint(report.Malicious[0]) != fmt.Sprint(want) {
		t.Fatalf("report %+v", report)
	}
	if !strings.Contains(got.stderr, "evil@1.0.0: MAL-2025-1") {
		t.Fatalf("stderr %q", got.stderr)
	}
}

func TestResultsWithoutMaliciousPackagesSayNothingOnStderr(t *testing.T) {
	api := newFakeAPI(t)
	loggedIn(t, api, readToken)

	got := run(t, namedResults...)

	if got.code != 0 || got.stderr != "" || !strings.Contains(got.stdout, `"malicious_packages": []`) {
		t.Fatalf("got %+v", got)
	}
}

func TestResultsOnAnInstanceWithoutMaliciousPackagesWarn(t *testing.T) {
	api := newFakeAPI(t)
	api.maliciousStatus = 404
	loggedIn(t, api, readToken)

	got := run(t, namedResults...)

	if got.code != 0 || !strings.Contains(got.stderr, "does not report known malicious packages") || !strings.Contains(got.stdout, `"malicious_packages": null`) {
		t.Fatalf("got %+v", got)
	}
}

func TestResultsFailWhenMaliciousPackagesCannotBeRead(t *testing.T) {
	api := newFakeAPI(t)
	api.maliciousStatus = 500
	loggedIn(t, api, readToken)

	got := run(t, namedResults...)

	if got.code != 1 || !strings.Contains(got.stderr, "reading the malicious packages of analysis analysis-1") {
		t.Fatalf("got %+v", got)
	}
}

func TestAMaliciousPackagesNameIsMadeSafeForTheLog(t *testing.T) {
	api := newFakeAPI(t)
	api.malicious = []map[string]any{malicious("MAL-2025-1", "evil\n::error::x", "1.0.0")}
	loggedIn(t, api, readToken)

	got := run(t, namedResults...)

	if strings.Contains(got.stderr, "\n::error") || !strings.Contains(got.stderr, "evil?::error::x@1.0.0") {
		t.Fatalf("stderr %q", got.stderr)
	}
}
