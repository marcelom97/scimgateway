# Releasing

For maintainers. A version of a Go module is published by its tag and can never be taken back, so [release.yml](../.github/workflows/release.yml) makes the tag last, after every check has passed on the commit. Nobody pushes a tag of v2 by hand.

## A release

1. Give the entries under `[Unreleased]` in [CHANGELOG.md](../CHANGELOG.md) a heading with the version and the date, `## [v2.0.0-beta.1] - 2027-01-15`. The release notes are this section.
2. Ask the script that the workflow asks: `make release-check VERSION=v2.0.0-beta.1`.
3. Merge, and run the workflow **Release** on `main` with that version.

The workflow shows what changed in the Go API since the last release. When it fails, use **Re-run failed jobs** on that run. That takes the same commit and goes on where it stopped, also after the tag is made. A new run takes the newest commit of the branch, and refuses a version that has its tag on an older one.

The workflow must be on `main`: GitHub runs it by hand only from the default branch, and it refuses every branch but `main` and `release-*`. So v2 is merged before its first beta.

The tag is pushed with the token of the workflow. GitHub can refuse that for a commit whose workflow files differ from those on `main`, as on an older `release-*` branch. Nothing is released then. Make the tag by hand on the commit the run has checked, with the notes of its changelog section:

```bash
git tag -a v2.0.4 -m v2.0.4 COMMIT && git push origin v2.0.4
gh release create v2.0.4 --verify-tag --title v2.0.4 --notes-file notes.md   # --prerelease for a beta or a candidate
```

`v2.0.0` must be its last release candidate. Only Markdown files may differ, and the modules that the candidate already had and that are not part of the core, such as `contrib/sqlfilter` and the examples.

## The filter module

`contrib/sqlfilter` has versions of its own, v0, and names the version of the core it needs. So the core comes first:

1. Release the core.
2. In `contrib/sqlfilter`, name that version and drop the `replace` line:

   ```bash
   go mod edit -dropreplace=github.com/marcelom97/scimgateway/v2 -require=github.com/marcelom97/scimgateway/v2@v2.0.0
   cd ../.. && make tidy
   ```

   Commit the `go.sum` this writes, which the check of the Go API needs, and the `go.mod` of the examples that changed with it. Give the module's [CHANGELOG.md](../contrib/sqlfilter/CHANGELOG.md) a version and a date.
3. `make release-check VERSION=v0.1.0 MODULE=contrib/sqlfilter`, merge, and run the workflow with the module `contrib/sqlfilter`. The tag is `contrib/sqlfilter/v0.1.0`.

Do the same after the first beta of the core, with `v0.1.0-beta.1` that names `v2.0.0-beta.1`: until the module has a version of its own, `go get` cannot find it.

From then on the module is tested with the released core. When it needs something the core has not released yet, put the line back, `replace github.com/marcelom97/scimgateway/v2 => ../..`, until the next release.

## A fix for an older version

When `main` has moved on, a fix for a released version of v2 is made on a branch from its tag: `release-2.0` from `v2.0.3`, for `v2.0.4`. The steps are the same, on that branch. Bring the fix and its section of `CHANGELOG.md` to `main` as well, or the next minor release has the mistake again.

v1 has a workflow of its own, in its own tree, that starts with a tag. For v1.4.2:

1. Make the branch `release-1.x`, once, from the last commit of v1 on `main` (`5065619`), before v2 is merged there. The tag `v1.4.2` is older than the section of `CHANGELOG.md` that describes it. In its `.github/workflows/release.yml`, remove the step that writes `CHANGELOG.md` to `main`: `main` is v2. In its `.goreleaser.yml`, set `release: make_latest: false` once v2.0.0 is out.
2. Make the fix, and write its section of `CHANGELOG.md`, on that branch.
3. When the tests have passed there, push the tag `v1.4.2`.
4. If v2 has the mistake too, fix it on `main` as well.

A fix for a vulnerability follows [SECURITY.md](../SECURITY.md): both versions are released together.

## A bad release

Never move or delete a tag. Release the next patch version with a `retract` line in `go.mod` that gives the reason, as [COMPATIBILITY.md](../COMPATIBILITY.md#a-bad-release) says.
