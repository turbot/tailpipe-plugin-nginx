# Threat model

This file says what the Nginx plugin for Tailpipe protects, who can reach it from outside, and the control at each
boundary. A change that removes or weakens a control named here needs a reason in its PR. `threat_model_test.go` fails
when the workflows or the parsing code drift from what this file names (see [Keeping it current](#keeping-it-current)).

## What the plugin is

A Go program Tailpipe starts as a child process (`tailpipe-plugin-nginx.plugin`). It turns lines of an nginx access log
into rows of the `nginx_access_log` table. It listens on no network port, runs no shell, writes no files, makes no
network calls of its own, and holds no credentials.

## Assets

- **The operator's machine and the Tailpipe process.** The plugin runs with the operator's own rights. A flaw that
  runs attacker-chosen code in the plugin runs it as the operator.
- **The integrity of the collected rows.** Rows are what people query for incidents and audits. A forged or
  mis-attributed row (a made-up client address, a request attributed to the wrong field) misleads them.
- **Availability of collection.** One hostile log line must not hang or crash the plugin, or stop the lines around it.
- **The release pipeline.** The signing and publishing credentials the workflows hold, and the integrity of the
  binaries users install.

## Who can reach what

| Actor | Trust | What they control |
|---|---|---|
| Anyone who can send a request to an nginx server whose log is collected | **Untrusted** | The text of request fields that nginx writes to the log: URI, method, protocol, referer, user agent, host, cookies, remote user. |
| The operator who writes the Tailpipe HCL | **Trusted** | The format `layout`, the source and its paths or buckets, the table partition. |
| The Tailpipe process and its SDK | **Trusted** | The other end of the plugin's channel. Their own security is their project's. |
| The storage a log is read from (a local disk, a cloud bucket) | **Trusted to hold the log, not to hold clean lines** | Whatever is in the file. A person who can write to the log location can write any line. |
| A contributor opening a PR | **Untrusted until reviewed** | The code of a PR, which CI builds and tests with a read-only token and no secrets. |
| A maintainer with write access | **Trusted** | Merges, tags and manual workflow runs. |

## Trust boundaries and their controls

### 1. Access log lines, parsed by the format regex and `EnrichRow`

Untrusted text enters at the artifact source's line reader and is matched by the regex built in
`tables/access_log/access_log_table_format.go`, then enriched in `AccessLogTable.EnrichRow`.

What can go wrong: a line that changes what the regex means, a line that makes matching slow, a value read as
something other than data, a value that lands in the wrong column, a line that stops its neighbours from loading.

| Control | Where | What it stops |
|---|---|---|
| **`regexp.QuoteMeta` on the layout** | `GetRegex` | The layout's own punctuation (`(`, `|`, `[`, `.`, `*`) is matched literally, so it cannot add groups, alternations or quantifiers to the regex. |
| **Token allow-list** (`getValidNginxTokenMap`) | `GetRegex`, `getRegexForSegment` | Only the listed `$tokens` become capture groups. An unknown token is an error at load time, never a pattern. Capture-group names come from the list, never from the layout or the log. |
| **Concatenated tokens refused** | `GetRegex` | `$a$b` has no boundary to split on, so it would attribute text to the wrong column. It is an error, not a guess. |
| **RE2 (Go `regexp`)** | `regexp.Compile`, the SDK's regex mapper | Matching runs in time linear in the line, with no backtracking, so a crafted line cannot cause catastrophic matching. |
| **nginx's own escaping** | nginx's `log_format` (`escape=default`) | nginx writes `"`, `\` and control characters in request fields as `\xNN`, so a field cannot close its own quotes or start a new line. The plugin relies on this and does not undo it. |
| **Values are data** | `EnrichRow` | Matched text goes into row columns and nowhere else: no `exec`, no file path, no URL, no SQL built here. Times go through the helper that parses them, and an unparseable `time_local` or `time_iso8601` is a row error, not a panic. |
| **Row errors, not crashes** | `EnrichRow`, the SDK mapper | A line that does not match, or a field that does not parse, fails that row and the collection goes on. |

Residual risks, accepted and named:

- **Reliance on nginx's escaping.** If the operator sets `escape=none` or `escape=json` or collects a log nginx did
  not write, a field can hold quotes. Fields matched lazily (`$request_uri`, `$http_referer`, `$http_user_agent`) are
  then bounded only by the text that follows them in the layout, and a hostile value can shift what lands in a
  neighbouring column. The plugin does not detect this.
- **A person who can write the log can forge any row.** The plugin cannot tell a real line from a written one.
- **Log injection into later tools.** The plugin keeps the text as it was logged. A tool that renders a value into a
  terminal, a page or a query must escape it; that is the consumer's control, not this plugin's.

### 2. The operator's HCL layout

The `layout` (and the format's name and description) come from the operator's own Tailpipe config. It is **trusted**,
but the plugin does not rely on that: the layout still goes through `QuoteMeta` and the token allow-list above, so a
pasted or generated layout cannot change the regex's meaning. `Validate` does no further checking; the check is in
`GetRegex`, which every path to a mapper goes through.

### 3. The go-plugin gRPC channel to Tailpipe

Tailpipe starts the plugin and talks to it over the SDK's local gRPC channel (HashiCorp go-plugin). The plugin
serves it with `plugin.Serve` and adds nothing of its own: no listener, no port, no authentication code. The channel
is local to the machine, between a parent and the child it started. The control is the SDK's and the operating
system's (process ownership, and the socket the SDK creates). The plugin is not meant to be started by hand, and
`main.go` takes one argument only, `metadata`, which prints the plugin's metadata and exits.

Anything that can reach that channel can drive the plugin as Tailpipe would, so the plugin is **not** a boundary
against another process running as the same user.

### 4. Artifact sources

The table accepts any artifact source (`constants.ArtifactSourceIdentifier`) with one row per line
(`artifact_source.WithRowPerLine`). Reading from disk or from cloud storage, the credentials for it, listing, downloading
and decompressing are done by the source in the SDK and Tailpipe, not by this plugin. This plugin never sees a
credential or a path, only lines of text. The boundary is therefore the line (boundary 1): whatever the source returns
is untrusted text, whether it came from a local file or a bucket.

### 5. CI and release workflows

Everything in `.github/workflows/`, the secrets each holds, and how each shared workflow is pinned:

| Workflow | Starts on | Token rights | Secrets it can use | What it runs |
|---|---|---|---|---|
| `test-pr.yml` | `pull_request` into `develop` | `contents: read` | none | Build, test, lint and a static-binary check on the PR's code. Actions are pinned to a commit; `persist-credentials: false`. |
| `test-candidate.yml` | `workflow_dispatch` (the release router) | `contents: read` | none | Builds and tests a release branch commit and a goreleaser snapshot; publishes nothing. Actions pinned to a commit. |
| `registry-publish.yml` | tag `v*` | `contents: read`, `packages: write` | none passed (the job's own `GITHUB_TOKEN` only) | Publishes the plugin to GHCR through `turbot/steampipe-workflows` `registry-publish-ghcr.yml`, **pinned to a commit SHA**. |
| `shipyard-release.yml` | push to `main`, tags, release PRs and reviews, manual | `contents: write`, `packages: write`, `id-token: write`, `attestations: write`, `pull-requests: write`, `issues: write`, `actions: write`, `statuses: write`, read on checks and deployments | `RELEASE_APP_PRIVATE_KEY`, `SHIPYARD_SLACK_BOT_TOKEN`, `SHIPYARD_ORG_TOKEN`, `WEB_BUILDS_APP_PRIVATE_KEY` | The release flow through `turbot/shipyard-workflows` `router.yml@v0`. Bot-started pushes are refused except three named actor ids. Identical in every repo; do not edit. |
| `shipyard-pr.yml` | `pull_request_target`, `issue_comment`, manual | `contents: read`, `pull-requests`, `issues`, `statuses`, `actions` write, `id-token: write` | none passed | PR checks through `turbot/shipyard-workflows` `pr.yml@v0`. `pull_request_target` runs the base branch's copy; the PR's code is data, not code to run. Comments count only if they start with `/`. Identical in every repo; do not edit. |
| `add-issue-to-project.yml` | issue opened | `contents: read` | **all** (`secrets: inherit`) | Adds the issue to a project through `turbot/steampipe-workflows` `assign-issue-to-project.yml@main`. |
| `stale.yml` | daily schedule, manual | `contents: read`, `issues: write`, `pull-requests: write` | none passed | Closes stale items through `turbot/steampipe-workflows` `stale.yml@main`. |
| `sync-labels.yml` | weekly schedule, manual | `contents: read`, `issues: write` | none passed | Syncs labels through `turbot/steampipe-workflows` `sync-labels.yml@main`. |

How each shared workflow is pinned:

- **A full commit SHA**: third-party actions (`actions/checkout`, `actions/setup-go`, `actions/upload-artifact`,
  `golangci/golangci-lint-action`, `goreleaser/goreleaser-action`) and the publish workflow in `registry-publish.yml`. A
  moved tag cannot change what runs.
- **A tag, `@v0`**: the two Shipyard workflows, which are a moving major version of Turbot's own release tooling and
  the only ones that see release secrets. A change to what `@v0` points at runs with those secrets. Accepted: the
  workflow repository is Turbot's own and is outside this repo's control.
- **A branch, `@main`**: `add-issue-to-project.yml`, `stale.yml`, `sync-labels.yml`. These follow Turbot's own
  workflow repo with no review here. They are kept to jobs that touch only issues and labels. **`add-issue-to-project.yml`
  passes every secret with `secrets: inherit` to a branch ref, the widest grant in the repo**; a change to it, or any
  new `@main` workflow that takes secrets, needs a reason in its PR.

Controls that hold for all of them:

- Every workflow sets `permissions:` explicitly; the top level of the Shipyard ones is `{}` and each job asks for what
  it needs.
- CI on a PR (`test-pr.yml`) has no secrets and a read-only token, so a PR's code cannot reach one.
- A value an actor chooses (a dispatch input, a branch name) is passed through `env:` and `with:`, not written into a
  shell line.
- Release secrets are named only in `shipyard-release.yml`, and are passed to the one shared workflow that needs them.
- The Linux release binaries are checked to be static, built with the Go version `go.mod` pins, and that must be the
  newest patch of its line, by `.github/scripts/check-release-binaries.sh`.

Residual risks: `@main` and `@v0` are mutable; goreleaser is installed as `~> v2`; a maintainer's account can start a
manual run of any workflow.

## Out of scope

- The security of Tailpipe, the plugin SDK, DuckDB and go-plugin themselves.
- The security of nginx and of what a log is stored on.
- What a person does with query results.
- A person with write access to the operator's machine or the repository's protected branches.

## Keeping it current

Change this file in the same PR as the change it describes: a new or changed workflow, a secret, a new token or
`regexp` use, a new way the plugin reads or writes data, a new source. `threat_model_test.go` at the repository root
checks that this file names every workflow in `.github/workflows/` and every secret they use, and that it names
each parsing control above. `tables/access_log/threat_model_controls_test.go` replays a hostile layout and hostile log
lines against `GetRegex` so that removing `QuoteMeta`, the token allow-list or the concatenation check fails a test.
