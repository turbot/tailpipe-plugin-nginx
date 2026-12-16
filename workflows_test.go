package main

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

var pinnedToCommit = regexp.MustCompile(`@[0-9a-f]{40}$`)

type workflowFile struct {
	Jobs map[string]struct {
		Uses    string `yaml:"uses"`
		Secrets any    `yaml:"secrets"`
	} `yaml:"jobs"`
}

// inheritedSecretsProblems returns one line for each job that hands every secret of this repo
// ("secrets: inherit") to a reusable workflow of another repo that is not pinned by full commit.
// Whatever lands on the branch or tag that workflow is called by would run with those secrets.
func inheritedSecretsProblems(t *testing.T, content []byte) []string {
	t.Helper()
	var wf workflowFile
	require.NoError(t, yaml.Unmarshal(content, &wf))
	var problems []string
	for name, job := range wf.Jobs {
		external := job.Uses != "" && job.Uses[0] != '.'
		if external && job.Secrets == "inherit" && !pinnedToCommit.MatchString(job.Uses) {
			problems = append(problems, name+" passes every secret to "+job.Uses)
		}
	}
	return problems
}

// TestWorkflowsDoNotInheritSecretsIntoUnpinnedWorkflows covers the removed add-issue-to-project.yml,
// which passed "secrets: inherit" to turbot/steampipe-workflows at @main.
func TestWorkflowsDoNotInheritSecretsIntoUnpinnedWorkflows(t *testing.T) {
	files, err := filepath.Glob(filepath.Join(".github", "workflows", "*.yml"))
	require.NoError(t, err)
	require.NotEmpty(t, files)
	for _, f := range files {
		content, err := os.ReadFile(f)
		require.NoError(t, err)
		assert.Empty(t, inheritedSecretsProblems(t, content), f)
	}
}

func TestInheritedSecretsCheckCatchesTheOldWorkflow(t *testing.T) {
	bad := []byte(`
jobs:
  add-to-project:
    uses: turbot/steampipe-workflows/.github/workflows/assign-issue-to-project.yml@main
    secrets: inherit
`)
	assert.Len(t, inheritedSecretsProblems(t, bad), 1)

	pinned := []byte(`
jobs:
  a:
    uses: turbot/steampipe-workflows/.github/workflows/x.yml@586ebe281bef4b7c64374defa9b55e20fadd03aa
    secrets: inherit
  b:
    uses: ./.github/workflows/local.yml
    secrets: inherit
  c:
    uses: turbot/steampipe-workflows/.github/workflows/x.yml@main
`)
	assert.Empty(t, inheritedSecretsProblems(t, pinned))
}
