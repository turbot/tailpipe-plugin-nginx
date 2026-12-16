package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// THREAT-MODEL.md is only useful while it matches the repo. These tests fail when a workflow or a secret is added
// without the threat model naming it, or when the model stops naming a parsing control.

func readThreatModel(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("THREAT-MODEL.md")
	if err != nil {
		t.Fatalf("THREAT-MODEL.md must exist at the repository root: %v", err)
	}
	return string(b)
}

func workflowFiles(t *testing.T) []string {
	t.Helper()
	var files []string
	for _, pattern := range []string{".github/workflows/*.yml", ".github/workflows/*.yaml"} {
		m, err := filepath.Glob(pattern)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, m...)
	}
	if len(files) == 0 {
		t.Fatal("no workflows found")
	}
	return files
}

// tableRow returns the threat model's row for a workflow: the line that starts "| `<file>` |".
func tableRow(doc, file string) (string, bool) {
	for _, line := range strings.Split(doc, "\n") {
		if strings.HasPrefix(line, "| `"+file+"` |") {
			return line, true
		}
	}
	return "", false
}

var (
	reTriggerBlock = regexp.MustCompile(`(?ms)^on:\s*\n(.*?)(?:^\S|\z)`)
	reTriggerKey   = regexp.MustCompile(`(?m)^  ([a-z_]+):`)
	rePermission   = regexp.MustCompile(`\b([a-z-]+):\s*(read|write)\b`)
	reSecret       = regexp.MustCompile(`secrets\.([A-Za-z0-9_]+)`)
	reReusable     = regexp.MustCompile(`(?m)^\s+uses:\s*(\S+)/\.github/workflows/([\w.-]+)@([^\s#]+)`)
	reStepUses     = regexp.MustCompile(`(?m)^\s+-?\s*uses:\s*([^\s#]+)@([^\s#]+)`)
	reSHA          = regexp.MustCompile(`^[0-9a-f]{40}$`)
	reWorkflowRow  = regexp.MustCompile("(?m)^\\| `([\\w.-]+\\.ya?ml)` \\|")
)

// Every workflow has a row in the threat model, and the row states what the workflow's file grants: its triggers,
// its permissions, the secrets it names or inherits, and the ref of each shared workflow it calls. Widening
// any of them in a workflow without updating the model fails here.
func Test_ThreatModel_RowMatchesEachWorkflow(t *testing.T) {
	doc := readThreatModel(t)
	for _, f := range workflowFiles(t) {
		name := filepath.Base(f)
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		text := string(raw)
		row, ok := tableRow(doc, name)
		if !ok {
			t.Errorf("THREAT-MODEL.md has no table row for workflow %s", name)
			continue
		}
		need := func(what, token string) {
			if !strings.Contains(row, token) {
				t.Errorf("%s: THREAT-MODEL.md row does not state %s (%s)", name, what, token)
			}
		}

		if m := reTriggerBlock.FindStringSubmatch(text); m != nil {
			for _, k := range reTriggerKey.FindAllStringSubmatch(m[1], -1) {
				need("trigger", "`"+k[1]+"`")
			}
		} else {
			t.Errorf("%s: could not find its `on:` block", name)
		}
		for _, m := range rePermission.FindAllStringSubmatch(text, -1) {
			need("permission", "`"+m[1]+": "+m[2]+"`")
		}
		if strings.Contains(text, "write-all") {
			t.Errorf("%s uses write-all; name each permission instead", name)
		}
		for _, m := range reSecret.FindAllStringSubmatch(text, -1) {
			if m[1] != "GITHUB_TOKEN" {
				need("secret", "`"+m[1]+"`")
			}
		}
		if strings.Contains(text, "secrets: inherit") {
			need("blanket secret grant", "`secrets: inherit`")
		}
		if !strings.Contains(text, "permissions:") {
			t.Errorf("%s sets no permissions:, so it gets the repository's default token rights; set them explicitly", name)
		}
		if strings.Contains(text, "toJSON(secrets") || strings.Contains(text, "secrets[") {
			t.Errorf("%s reads secrets as a whole; name each secret so THREAT-MODEL.md can state it", name)
		}
		for _, m := range reReusable.FindAllStringSubmatch(text, -1) {
			need("shared workflow's repository", "`"+m[1]+"`")
			if reSHA.MatchString(m[3]) {
				need("shared workflow pinned to a commit", "`"+m[2]+"`")
				need("shared workflow pinned to a commit", "commit SHA")
			} else {
				need("shared workflow ref", "`"+m[2]+"@"+m[3]+"`")
			}
		}
		// the model says every step's action is pinned to a commit
		for _, m := range reStepUses.FindAllStringSubmatch(text, -1) {
			if strings.Contains(m[1], ".github/workflows/") || strings.HasPrefix(m[1], "./") {
				continue
			}
			if !reSHA.MatchString(m[2]) {
				t.Errorf("%s: action %s@%s is not pinned to a commit SHA, which THREAT-MODEL.md says every action is", name, m[1], m[2])
			}
		}
	}
}

// A row for a workflow that no longer exists states a control that does not hold, so it fails here too.
func Test_ThreatModel_NoRowForAMissingWorkflow(t *testing.T) {
	doc := readThreatModel(t)
	have := map[string]bool{}
	for _, f := range workflowFiles(t) {
		have[filepath.Base(f)] = true
	}
	for _, m := range reWorkflowRow.FindAllStringSubmatch(doc, -1) {
		if !have[m[1]] {
			t.Errorf("THREAT-MODEL.md has a row for %s, which is not in .github/workflows/; delete the row", m[1])
		}
	}
}

func Test_ThreatModel_NamesTheParsingControls(t *testing.T) {
	doc := readThreatModel(t)
	for _, want := range []string{
		"regexp.QuoteMeta", "getValidNginxTokenMap", "RE2", "EnrichRow", "nginx's own escaping",
		"go-plugin", "artifact source", "Concatenated tokens refused", "@main", "@v0", "commit SHA",
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("THREAT-MODEL.md no longer names %q", want)
		}
	}
}
