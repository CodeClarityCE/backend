package cmd

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

const noLockfile = "package.json has no lockfile (package-lock.json, yarn.lock, pnpm-lock.yaml)"

// skippedSteps is an analysis's steps as the API returns them, with an SBOM step that skipped folders.
func skippedSteps(folders ...map[string]any) [][]map[string]any {
	return [][]map[string]any{
		{
			{"Name": "js-sbom", "Status": "success", "Result": map[string]any{"sbomKey": "key", "skipped_folders": folders}},
			{"Name": "php-sbom", "Status": "skipped", "Result": map[string]any{"skip_reason": "does not apply"}},
		},
		{{"Name": "vuln-finder", "Status": "success", "Result": nil}},
	}
}

func folder(path, reason string) map[string]any {
	return map[string]any{"path": path, "reason": reason}
}

// resultsWith is results of analysis-1 with more flags.
func resultsWith(flags ...string) []string {
	return append([]string{"results", "--project", "project-1", "--analysis", "analysis-1", "--manifest", "package-lock.json"}, flags...)
}

func TestSkippedFoldersWarnAndFailOnlyWithAThreshold(t *testing.T) {
	one := skippedSteps(folder("examples/demo", noLockfile))
	critical := []map[string]any{finding("CVE-2024-0001", "CRITICAL", 9.8, "lodash", "4.17.20")}
	for _, tc := range []struct {
		name     string
		steps    any
		findings []map[string]any
		args     []string
		code     int
		warns    bool
	}{
		{name: "none skipped", steps: skippedSteps(), args: []string{"--fail-on", "high"}},
		{name: "older API", args: []string{"--fail-on", "high"}},
		{name: "steps of another shape", steps: "none", args: []string{"--fail-on", "high"}},
		{name: "no threshold", steps: one, warns: true},
		{name: "threshold", steps: one, args: []string{"--fail-on", "high"}, code: 1, warns: true},
		{name: "threshold, accepted", steps: one, args: []string{"--fail-on", "high", "--allow-skipped-folders"}, warns: true},
		{name: "findings too", steps: one, findings: critical, args: []string{"--fail-on", "high"}, code: 3, warns: true},
		{name: "findings, accepted", steps: one, findings: critical, args: []string{"--fail-on", "high", "--allow-skipped-folders"}, code: 3, warns: true},
	} {
		for _, format := range []string{"json", "sarif", "cyclonedx"} {
			t.Run(tc.name+" "+format, func(t *testing.T) {
				api := newFakeAPI(t)
				api.steps, api.findings = tc.steps, tc.findings
				api.sbom = map[string][]map[string]any{".": {}}
				loggedIn(t, api, readToken)

				got := run(t, resultsWith(append([]string{"--format", format}, tc.args...)...)...)

				if got.code != tc.code {
					t.Fatalf("exit %d, want %d: %+v", got.code, tc.code, got)
				}
				if !json.Valid([]byte(got.stdout)) || strings.Contains(got.stdout, "examples/demo") {
					t.Errorf("stdout is not only the report: %s", got.stdout)
				}
				if warned := strings.Contains(got.stderr, "examples/demo: "+noLockfile); warned != tc.warns {
					t.Errorf("warned %v, want %v: %q", warned, tc.warns, got.stderr)
				}
				accepted := strings.Contains(strings.Join(tc.args, " "), "--allow-skipped-folders")
				incomplete := strings.Contains(got.stderr, "1 folder was skipped; --allow-skipped-folders accepts that")
				if want := tc.warns && !accepted && len(tc.args) > 0; incomplete != want {
					t.Errorf("named the skipped folders in the error %v, want %v: %q", incomplete, want, got.stderr)
				}
				if tc.code == exitFindings && !strings.Contains(got.stderr, "1 finding at or above high") {
					t.Errorf("stderr %q", got.stderr)
				}
			})
		}
	}
}

func TestAnalyzeOnlyWarnsAboutSkippedFolders(t *testing.T) {
	api := newFakeAPI(t)
	api.steps = skippedSteps(folder("examples/demo", noLockfile))
	loggedIn(t, api, goodToken)

	got := run(t, "analyze", project(t), "--wait")

	if got.code != 0 || !json.Valid([]byte(got.stdout)) || strings.Contains(got.stdout, "examples/demo") {
		t.Fatalf("got %+v", got)
	}
	if !strings.Contains(got.stderr, "examples/demo: "+noLockfile) {
		t.Fatalf("stderr %q", got.stderr)
	}
}

func TestSkippedFoldersAreReportedWhenTheFindingsCannotBeRead(t *testing.T) {
	api := newFakeAPI(t)
	api.steps = skippedSteps(folder("examples/demo", noLockfile))
	loggedIn(t, api, readToken)

	got := run(t, resultsWith("--workspace", "unknown", "--format", "cyclonedx")...)

	if got.code != 1 || !strings.Contains(got.stderr, "examples/demo") {
		t.Fatalf("got %+v", got)
	}
}

func TestManySkippedFoldersAreCapped(t *testing.T) {
	api := newFakeAPI(t)
	var folders []map[string]any
	for i := range 50 {
		folders = append(folders, folder(fmt.Sprintf("examples/%02d", i), noLockfile))
	}
	// Two plugins can report the same folder.
	api.steps = append(skippedSteps(folders...), skippedSteps(folders...)...)
	loggedIn(t, api, readToken)

	got := run(t, resultsWith("--fail-on", "high")...)

	if n := strings.Count(got.stderr, "examples/"); n != maxSkippedShown {
		t.Errorf("listed %d folders, want %d", n, maxSkippedShown)
	}
	if !strings.Contains(got.stderr, "and 30 more") || !strings.Contains(got.stderr, "50 folders were skipped") {
		t.Errorf("stderr %q", got.stderr)
	}
}

func TestSkippedFolderNamesCannotControlTheTerminalOrTheRunner(t *testing.T) {
	api := newFakeAPI(t)
	api.steps = skippedSteps(
		folder("a\r\n::error::x", "\x1b[2Kgone\u2028##[error]y\u202e"),
		folder("::add-mask::z\u009b1m", "##vso[task.complete]\u0085done"),
		folder("exämples/デモ", strings.Repeat("long", 500)),
		map[string]any{"path": 7},
	)
	loggedIn(t, api, readToken)

	got := run(t, resultsWith("--fail-on", "high")...)

	if got.code != 1 {
		t.Fatalf("got %+v", got)
	}
	if strings.ContainsAny(got.stderr, "\x1b\r\u0085\u009b\u2028\u202e#[") {
		t.Errorf("unsafe characters in %q", got.stderr)
	}
	for line := range strings.Lines(got.stderr) {
		if strings.HasPrefix(strings.TrimSpace(line), "::") || len(line) > 1000 {
			t.Errorf("unsafe line %q", line)
		}
	}
	if !strings.Contains(got.stderr, "exämples/デモ") || !strings.Contains(got.stderr, "4 folders were skipped") {
		t.Errorf("stderr %q", got.stderr)
	}
}
