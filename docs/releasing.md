# Releasing

For maintainers. A version of a Go module is published by its tag and can never be taken back, so [release.yml](../.github/workflows/release.yml) makes the tag last, after every check has passed on the commit. Nobody pushes a tag of v2 by hand.

## A release

1. Give the entries under `[Unreleased]` in [CHANGELOG.md](../CHANGELOG.md) a heading with the version and the date, `## [v2.0.0-beta.1] - 2027-01-15`. The release notes are this section.
2. Ask the script that the workflow asks: `make release-check VERSION=v2.0.0-beta.1`.
3. Merge, and run the workflow **Release** on `main` with that version.

The workflow shows what changed in the Go API since the last release. When it fails after the tag is made, run it again with the same version on the same commit: it goes on where it stopped.

`v2.0.0` must be its last release candidate. Only Markdown files may differ.

## The filter module

`contrib/sqlfilter` has versions of its own, v0, and names the version of the core it needs. So the core comes first:

1. Release the core.
2. In `contrib/sqlfilter`, `go get github.com/marcelom97/scimgateway/v2@<that version>`, and give its [CHANGELOG.md](../contrib/sqlfilter/CHANGELOG.md) a version and a date.
3. `make release-check VERSION=v0.1.0 MODULE=contrib/sqlfilter`, merge, and run the workflow with the module `contrib/sqlfilter`. The tag is `contrib/sqlfilter/v0.1.0`.

## A fix for an older version

A fix for the last minor version of v2, when `main` has moved on, is made on a branch `release-2.x` from its tag. The steps are the same, on that branch.

v1 has a workflow of its own, in its own tree, that starts with a tag. For v1.4.2:

1. Make the branch `release-1.x` from the tag `v1.4.1`, once. In its `.github/workflows/release.yml`, remove the step that writes `CHANGELOG.md` to `main`: `main` is v2. In its `.goreleaser.yml`, set `release: make_latest: false` once v2.0.0 is out.
2. Make the fix, and write its section of `CHANGELOG.md`, on that branch.
3. When the tests have passed there, push the tag `v1.4.2`.

A fix for a vulnerability follows [SECURITY.md](../SECURITY.md): both versions are released together.

## A bad release

Never move or delete a tag. Release the next patch version with a `retract` line in `go.mod` that gives the reason, as [COMPATIBILITY.md](../COMPATIBILITY.md#a-bad-release) says.
