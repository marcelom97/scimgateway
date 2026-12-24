#!/usr/bin/env bash
# Checks that this commit can be released as a version, and writes what the
# release needs: release-check.sh <version> [contrib/sqlfilter]
#
# It prints the name of the tag, and leaves the notes in $NOTES if that is
# set. It changes nothing: the tag is made by .github/workflows/release.yml.
set -euo pipefail

version=${1:-} module=${2:-}
fail() { echo "cannot release: $*" >&2; exit 1; }

case $module in
"") major=2 tag=$version changelog=CHANGELOG.md ;;
contrib/sqlfilter) major=0 tag=$module/$version changelog=$module/CHANGELOG.md ;;
*) fail "$module is not a module that is released" ;;
esac
[[ $version =~ ^v$major\.[0-9]+\.[0-9]+(-(alpha|beta|rc)\.[1-9][0-9]*)?$ ]] ||
	fail "\"$version\" is no version of this module: v$major.x.y, or v$major.x.y-alpha.n, -beta.n, -rc.n"

[[ -z $(git status --porcelain) ]] || fail "there are changes that are not committed"
# A tag on this commit is a release that stopped half way, and may go on
if tagged=$(git rev-parse -q --verify "refs/tags/$tag^{commit}") && [[ $tagged != $(git rev-parse HEAD) ]]; then
	fail "the tag $tag exists, on another commit. A version is never released again: take the next one"
fi

# The notes are the section of this version, and nothing waits above it
[[ -f $changelog ]] || fail "there is no $changelog"
notes=$(awk -v head="## [$version]" 'index($0, "## [") == 1 { found = index($0, head) == 1; next } found' "$changelog")
[[ -n ${notes//[[:space:]]/} ]] || fail "$changelog has no section \"## [$version] - <date>\", or it is empty"
grep -qE "^## \[${version//./\\.}\] - [0-9]{4}-[0-9]{2}-[0-9]{2}$" "$changelog" || fail "the section of $version in $changelog has no date"
waiting=$(awk 'index($0, "## [Unreleased]") == 1 { found = 1; next } index($0, "## [") == 1 { found = 0 } found' "$changelog")
[[ -z ${waiting//[[:space:]]/} ]] || fail "$changelog has entries under [Unreleased]: they belong to $version, or do not belong in this commit"

# What is final was a candidate: only documents may differ from the last one,
# and the directories that are modules of their own, now and in the candidate
if [[ -z $module && $version =~ ^v2\.0\.0$ ]]; then
	candidate=$(git tag --list "$version-rc.*" --sort=-version:refname | head -n 1)
	[[ -n $candidate ]] || fail "$version had no release candidate"
	others=()
	while read -r mod; do others+=(":(exclude)$(dirname "$mod")"); done < <(
		comm -12 <(git ls-files '*/go.mod' | sort) <(git ls-tree -r --name-only "$candidate" | grep '/go\.mod$' | sort)
	)
	changed=$(git diff --name-only "$candidate" HEAD -- . ':(exclude,glob)**/*.md' "${others[@]}")
	[[ -z $changed ]] || fail "since $candidate more than documents changed: ${changed//$'\n'/, }"
fi

# Who imports the filter module gets the core it names, not the one beside it
if [[ $module == contrib/sqlfilter ]]; then
	! grep -q '^replace' "$module/go.mod" || fail "$module/go.mod replaces the core by the one beside it. docs/releasing.md says how to drop the line"
	core=$(cd "$module" && GOWORK=off go list -m -f '{{.Version}}' github.com/marcelom97/scimgateway/v2)
	git rev-parse -q --verify "refs/tags/$core" >/dev/null || fail "$module needs the core at $core, which is not released. Set it to a released version"
fi

[[ -z ${NOTES:-} ]] || printf '%s\n' "$notes" >"$NOTES"
echo "$tag"
