package main

import (
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// The shared publish workflow installs its own Go with actions/setup-go, which sets GOTOOLCHAIN=local, so
// go.mod's `toolchain` line alone does not change the Go that builds a release. Each build in .goreleaser.yml
// sets GOTOOLCHAIN to the same version instead. The PR job sets up Go from go.mod, so the binaries it builds
// already use the pin whatever .goreleaser.yml says: the only check that sees a missing or stale setting is
// this test, which reads the config itself.

var toolchainLine = regexp.MustCompile(`(?m)^toolchain\s+(\S+)\s*$`)

// pinnedGoVersion returns the version of go.mod's `toolchain` line.
func pinnedGoVersion(goMod []byte) (string, error) {
	m := toolchainLine.FindSubmatch(goMod)
	if m == nil {
		return "", fmt.Errorf("go.mod has no 'toolchain' line, so no Go version is pinned")
	}
	return string(m[1]), nil
}

type goreleaserFile struct {
	Builds []struct {
		ID  string   `yaml:"id"`
		Env []string `yaml:"env"`
	} `yaml:"builds"`
}

// releaseGoProblems returns one line for each build in the goreleaser config that does not set
// GOTOOLCHAIN to pin, and one when the config has no builds at all.
func releaseGoProblems(pin string, goreleaser []byte) ([]string, error) {
	var cfg goreleaserFile
	if err := yaml.Unmarshal(goreleaser, &cfg); err != nil {
		return nil, err
	}
	if len(cfg.Builds) == 0 {
		return []string{"the release config has no builds, so none is built with " + pin}, nil
	}
	var problems []string
	for _, b := range cfg.Builds {
		set := false
		for _, e := range b.Env {
			v, ok := strings.CutPrefix(e, "GOTOOLCHAIN=")
			if !ok {
				continue
			}
			set = true
			if v != pin {
				problems = append(problems, fmt.Sprintf("build %s sets GOTOOLCHAIN=%s, but go.mod pins %s", b.ID, v, pin))
			}
		}
		if !set {
			problems = append(problems, fmt.Sprintf("build %s does not set GOTOOLCHAIN=%s (go.mod pins %s, and the publish workflow's own Go is used without it)", b.ID, pin, pin))
		}
	}
	return problems, nil
}

func TestReleaseBuildsUseTheGoVersionGoModPins(t *testing.T) {
	goMod, err := os.ReadFile("go.mod")
	require.NoError(t, err)
	pin, err := pinnedGoVersion(goMod)
	require.NoError(t, err)

	goreleaser, err := os.ReadFile(".goreleaser.yml")
	require.NoError(t, err)
	problems, err := releaseGoProblems(pin, goreleaser)
	require.NoError(t, err)
	assert.Empty(t, problems, "every build in .goreleaser.yml must set GOTOOLCHAIN=%s, the version go.mod pins; bump them together", pin)
}

func TestPinnedGoVersion(t *testing.T) {
	pin, err := pinnedGoVersion([]byte("module x\n\ngo 1.26.0\n\ntoolchain go1.26.12\n"))
	require.NoError(t, err)
	assert.Equal(t, "go1.26.12", pin)

	_, err = pinnedGoVersion([]byte("module x\n\ngo 1.26.0\n"))
	assert.ErrorContains(t, err, "no 'toolchain' line")
}

const buildsWith = `
builds:
  - id: linux-amd64
    env:
      - CGO_ENABLED=0
%s
  - id: darwin-arm64
    env:
      - CGO_ENABLED=0
%s
`

func configWith(first, second string) []byte {
	return []byte(fmt.Sprintf(buildsWith, first, second))
}

func TestReleaseGoCheck(t *testing.T) {
	const set = "      - GOTOOLCHAIN=go1.26.12"

	t.Run("every build set to the pin passes", func(t *testing.T) {
		problems, err := releaseGoProblems("go1.26.12", configWith(set, set))
		require.NoError(t, err)
		assert.Empty(t, problems)
	})

	t.Run("the pin and the setting bumped together pass", func(t *testing.T) {
		bumped := "      - GOTOOLCHAIN=go1.26.13"
		problems, err := releaseGoProblems("go1.26.13", configWith(bumped, bumped))
		require.NoError(t, err)
		assert.Empty(t, problems)
	})

	t.Run("the setting deleted from a build fails, naming the pin", func(t *testing.T) {
		problems, err := releaseGoProblems("go1.26.12", configWith(set, ""))
		require.NoError(t, err)
		require.Len(t, problems, 1)
		assert.Contains(t, problems[0], "darwin-arm64")
		assert.Contains(t, problems[0], "go1.26.12")
	})

	t.Run("the setting deleted from every build fails once per build", func(t *testing.T) {
		problems, err := releaseGoProblems("go1.26.12", configWith("", ""))
		require.NoError(t, err)
		assert.Len(t, problems, 2)
	})

	t.Run("the pin bumped and the setting left behind fails, naming both", func(t *testing.T) {
		problems, err := releaseGoProblems("go1.26.13", configWith(set, set))
		require.NoError(t, err)
		require.Len(t, problems, 2)
		assert.Contains(t, problems[0], "GOTOOLCHAIN=go1.26.12")
		assert.Contains(t, problems[0], "pins go1.26.13")
	})

	t.Run("the setting changed to another version fails", func(t *testing.T) {
		problems, err := releaseGoProblems("go1.26.12", configWith(set, "      - GOTOOLCHAIN=go1.26.10"))
		require.NoError(t, err)
		require.Len(t, problems, 1)
		assert.Contains(t, problems[0], "GOTOOLCHAIN=go1.26.10")
	})

	t.Run("GOTOOLCHAIN=local does not pass", func(t *testing.T) {
		problems, err := releaseGoProblems("go1.26.12", configWith(set, "      - GOTOOLCHAIN=local"))
		require.NoError(t, err)
		assert.Len(t, problems, 1)
	})

	t.Run("a second setting that differs fails even when the first matches", func(t *testing.T) {
		problems, err := releaseGoProblems("go1.26.12", configWith(set+"\n      - GOTOOLCHAIN=go1.26.10", set))
		require.NoError(t, err)
		assert.Len(t, problems, 1)
	})

	t.Run("a config with no builds fails", func(t *testing.T) {
		problems, err := releaseGoProblems("go1.26.12", []byte("archives: []\n"))
		require.NoError(t, err)
		assert.Len(t, problems, 1)
	})

	t.Run("a config that is not valid YAML is an error, not a pass", func(t *testing.T) {
		_, err := releaseGoProblems("go1.26.12", []byte("builds: [\n"))
		assert.Error(t, err)
	})
}
