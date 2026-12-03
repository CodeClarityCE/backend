package cmd

import (
	"strings"
	"testing"
)

// fakeVEX is an OpenVEX document as the API writes it: compact, keys in its own order.
const fakeVEX = `{"@context":"https://openvex.dev/ns/v0.2.0","@id":"urn:codeclarity:vex:abc","author":"Acme Shop","timestamp":"2030-01-01T00:00:00.000Z","version":1,"tooling":"CodeClarity","statements":[{"vulnerability":{"name":"CVE-2099-7002"},"timestamp":"2029-05-01T10:00:00.000Z","products":[{"@id":"urn:codeclarity:project:project-1","subcomponents":[{"@id":"pkg:npm/qs@1.0.0"}]}],"status":"affected","action_statement":"No fix available"}]}`

func TestVEXWritesTheAPIsDocumentUnchanged(t *testing.T) {
	api := newFakeAPI(t)
	analysedWithReadToken(t, api)

	got := run(t, "vex", "--format", "openvex")

	if got.code != 0 || got.stdout != fakeVEX {
		t.Fatalf("got %+v", got)
	}
	if api.vexQuery != "analysis_id=analysis-1&format=openvex" {
		t.Errorf("asked for %q", api.vexQuery)
	}
}

func TestVEXOfAProjectStatesItsCurrentAnalysis(t *testing.T) {
	api := newFakeAPI(t)
	loggedIn(t, api, readToken)

	got := run(t, "vex", "--project", "project-1", "--format", "openvex")

	if got.code != 0 || got.stdout != fakeVEX {
		t.Fatalf("got %+v", got)
	}
	if api.vexQuery != "format=openvex" {
		t.Errorf("asked for %q", api.vexQuery)
	}
}

func TestVEXOfAProjectWithoutAnAnalysisSaysSo(t *testing.T) {
	api := newFakeAPI(t)
	loggedIn(t, api, readToken)

	got := run(t, "vex", "--project", "project-empty", "--format", "openvex")

	if got.code != 1 || !strings.Contains(got.stderr, "VexAnalysisNotAvailable") || got.stdout != "" {
		t.Fatalf("got %+v", got)
	}
}

func TestVEXRefusesAnUnknownFormatAndAnAnalysisWithoutItsProject(t *testing.T) {
	api := newFakeAPI(t)
	loggedIn(t, api, readToken)

	unknown := run(t, "vex", "--project", "project-1", "--format", "spdx")
	alone := run(t, "vex", "--analysis", "analysis-1", "--format", "openvex")

	if unknown.code != 1 || !strings.Contains(unknown.stderr, "openvex") {
		t.Errorf("unknown format: got %+v", unknown)
	}
	if alone.code != 1 || !strings.Contains(alone.stderr, "--analysis needs --project") {
		t.Errorf("analysis alone: got %+v", alone)
	}
	if n := api.count("GET", "/projects/project-1/vex"); n != 0 {
		t.Errorf("called the API %d times", n)
	}
}

func TestVEXAsksTheAPIForCycloneDX(t *testing.T) {
	api := newFakeAPI(t)
	loggedIn(t, api, readToken)

	got := run(t, "vex", "--project", "project-1", "--analysis", "analysis-1", "--format", "cyclonedx")

	if got.code != 0 || got.stdout != fakeVEX {
		t.Fatalf("got %+v", got)
	}
	if api.vexQuery != "analysis_id=analysis-1&format=cyclonedx" {
		t.Errorf("asked for %q", api.vexQuery)
	}
}
