## Kind: design

# PR #76: the bump is already superseded by the base

**Feedback:** the verdict's Blocking item asks for a proof record (build and lint rows) for the SDK 0.9.2 -> 0.9.5 bump, and the branch conflicts with `develop` (`mergeStateStatus` DIRTY).

**Why I cannot action it:** `develop` already builds on `tailpipe-plugin-sdk` v0.10.1 and Go 1.26.0 (#83). This branch pins v0.9.5 and Go 1.24.0. Merging `develop` in conflicts in `go.mod` and `go.sum`. Every resolution is either a downgrade of the SDK, or taking `develop`'s files, which leaves the PR with no diff. Neither is a bump worth proving or merging.

**Recommendation:** close this PR as superseded by #83. Dependabot opens a new PR if a later SDK version appears. No code change was made and nothing was pushed.
