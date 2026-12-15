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

func Test_ThreatModel_NamesEveryWorkflow(t *testing.T) {
	doc := readThreatModel(t)
	files, err := filepath.Glob(".github/workflows/*.yml")
	if err != nil || len(files) == 0 {
		t.Fatalf("no workflows found (err %v)", err)
	}
	for _, f := range files {
		name := filepath.Base(f)
		if !strings.Contains(doc, "`"+name+"`") {
			t.Errorf("THREAT-MODEL.md does not name workflow %s", name)
		}
	}
}

func Test_ThreatModel_NamesEverySecret(t *testing.T) {
	doc := readThreatModel(t)
	files, _ := filepath.Glob(".github/workflows/*.yml")
	re := regexp.MustCompile(`secrets\.([A-Za-z0-9_]+)`)
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range re.FindAllStringSubmatch(string(b), -1) {
			if m[1] == "GITHUB_TOKEN" {
				continue
			}
			if !strings.Contains(doc, "`"+m[1]+"`") {
				t.Errorf("THREAT-MODEL.md does not name secret %s used in %s", m[1], filepath.Base(f))
			}
		}
		// a blanket grant of every secret must be named as such
		if strings.Contains(string(b), "secrets: inherit") && !strings.Contains(doc, "secrets: inherit") {
			t.Errorf("%s passes every secret with `secrets: inherit`; THREAT-MODEL.md does not name that", filepath.Base(f))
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
