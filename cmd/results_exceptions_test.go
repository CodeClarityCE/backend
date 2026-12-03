package cmd

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// exception is an active exception as the API attaches it to an affected entry.
func exception(id, kind, statement string) map[string]any {
	return map[string]any{
		"id": id, "kind": kind, "justification": nil, "statement": statement, "external_url": nil,
		"expires_on": nil, "created_by_name": "John Doe", "created_on": "2026-11-30T10:00:00.000Z",
	}
}

// except attaches an exception to the affected entries of a finding at the given indexes.
func except(f map[string]any, e map[string]any, entries ...int) map[string]any {
	for _, i := range entries {
		f["Affected"].([]map[string]any)[i]["exception"] = e
	}
	return f
}

func TestResultsFailOnIgnoresAFullyExceptedFinding(t *testing.T) {
	api := newFakeAPI(t)
	api.findings = []map[string]any{
		except(finding("GHSA-aaaa-bbbb-cccc", "HIGH", 7.5, "ms", "0.7.1", "ms", "0.7.0"), exception("e-1", "false_positive", "Not our ms."), 0, 1),
		finding("CVE-2024-0003", "MEDIUM", 5.0, "axios", "0.21.1"),
	}
	loggedIn(t, api, goodToken)

	got := run(t, "results", "--project", "project-1", "--analysis", "analysis-1", "--fail-on", "high")

	if got.code != 0 {
		t.Fatalf("got %+v", got)
	}
	// The excepted finding is still printed, marked by its exception.
	if !strings.Contains(got.stdout, "GHSA-aaaa-bbbb-cccc") {
		t.Fatalf("excepted finding missing: %s", got.stdout)
	}
}

func TestResultsFailOnCountsAPartlyExceptedFinding(t *testing.T) {
	api := newFakeAPI(t)
	api.findings = []map[string]any{
		except(finding("GHSA-aaaa-bbbb-cccc", "HIGH", 7.5, "ms", "0.7.1", "ms", "0.7.0"), exception("e-1", "false_positive", "Not our ms."), 0),
	}
	loggedIn(t, api, goodToken)

	got := run(t, "results", "--project", "project-1", "--analysis", "analysis-1", "--fail-on", "high")

	if got.code != 3 || !strings.Contains(got.stderr, "1 finding at or above high") {
		t.Fatalf("got %+v", got)
	}
}

func TestResultsJSONCarriesTheExceptionOnTheExceptedEntryOnly(t *testing.T) {
	api := newFakeAPI(t)
	api.findings = []map[string]any{
		except(finding("GHSA-aaaa-bbbb-cccc", "HIGH", 7.5, "ms", "0.7.1", "ms", "0.7.0"), exception("e-1", "not_affected", "Never parsed."), 1),
	}
	api.findings[0]["Affected"].([]map[string]any)[1]["exception"].(map[string]any)["justification"] = "vulnerable_code_not_in_execute_path"
	loggedIn(t, api, goodToken)

	got := run(t, "results", "--project", "project-1", "--analysis", "analysis-1", "--format", "json")

	var report struct {
		Findings []struct {
			Affected []map[string]any `json:"affected"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(got.stdout), &report); err != nil || got.code != 0 {
		t.Fatalf("got %+v (%v)", got, err)
	}
	affected := report.Findings[0].Affected
	if len(affected) != 2 {
		t.Fatalf("affected %v", affected)
	}
	if _, ok := affected[0]["exception"]; ok {
		t.Fatalf("unexcepted entry has an exception: %v", affected[0])
	}
	want := map[string]any{
		"id": "e-1", "kind": "not_affected", "justification": "vulnerable_code_not_in_execute_path",
		"statement": "Never parsed.", "external_url": nil, "expires_on": nil,
		"created_by_name": "John Doe", "created_on": "2026-11-30T10:00:00.000Z",
	}
	if !reflect.DeepEqual(affected[1]["exception"], want) {
		t.Fatalf("exception %v, want %v", affected[1]["exception"], want)
	}
}

func TestResultsSARIFSuppressesExceptedResultsOnly(t *testing.T) {
	api := newFakeAPI(t)
	api.findings = []map[string]any{
		except(finding("GHSA-aaaa-bbbb-cccc", "HIGH", 7.5, "ms", "0.7.1", "ms", "0.7.0"), exception("e-1", "accepted_risk", "Fixed next sprint."), 0),
	}
	loggedIn(t, api, goodToken)
	t.Chdir(t.TempDir())

	got := run(t, "results", "--project", "project-1", "--analysis", "analysis-1", "--format", "sarif", "--manifest", "package-lock.json")

	var log struct {
		Runs []struct {
			Results []struct {
				Message      struct{ Text string }
				Suppressions []map[string]any `json:"suppressions"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal([]byte(got.stdout), &log); err != nil || got.code != 0 {
		t.Fatalf("got %+v (%v)", got, err)
	}
	results := log.Runs[0].Results
	if len(results) != 2 {
		t.Fatalf("results %+v", results)
	}
	want := []map[string]any{{"kind": "external", "status": "accepted", "justification": "accepted_risk: Fixed next sprint."}}
	if !strings.Contains(results[0].Message.Text, "ms@0.7.1") || !reflect.DeepEqual(results[0].Suppressions, want) {
		t.Fatalf("excepted result %+v", results[0])
	}
	if results[1].Suppressions != nil {
		t.Fatalf("unexcepted result suppressed: %+v", results[1])
	}
}

func TestResultsWorkWithAnAPIBeforeExceptions(t *testing.T) {
	api := newFakeAPI(t)
	api.beforeExceptions = true
	api.findings = []map[string]any{finding("GHSA-aaaa-bbbb-cccc", "HIGH", 7.5, "ms", "0.7.1")}
	loggedIn(t, api, goodToken)

	got := run(t, "results", "--project", "project-1", "--analysis", "analysis-1", "--fail-on", "high")

	if got.code != 3 || strings.Contains(got.stdout, "exception") || !strings.Contains(got.stdout, `"package": "ms"`) {
		t.Fatalf("got %+v", got)
	}
}
