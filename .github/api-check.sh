#!/usr/bin/env bash
# Compares the Go API with the last release: api-check.sh [version] [contrib/sqlfilter]
#
# It fails when the API needs another version than the one given, or cannot
# follow the last final release. Between pre-releases the API may change, so
# what changed since the last one is only shown: it belongs in the notes.
#
# The last release is the last one this commit has in its history. On a
# branch for fixes that is not the highest version there is.
set -euo pipefail

version=${1:-} module=${2:-}
root=$(git rev-parse --show-toplevel)
cd "$root/$module"
export GOWORK=off
gorelease() { go tool -modfile="$root/tools/go.mod" gorelease "$@"; }

if [[ -n $version ]] && tagged=$(git rev-parse -q --verify "refs/tags/${module:+$module/}$version^{commit}") && [[ $tagged == $(git rev-parse HEAD) ]]; then
	echo "$version is tagged on this commit: its API was checked before that"
	exit 0
fi

released=$(git -c versionsort.suffix=- tag --merged HEAD --list "${module:-v2.*}${module:+/v*}" --sort=-version:refname)
released=${released//$module\//}
last=$(head -n 1 <<<"$released")
final=$(grep -v -e - <<<"$released" | head -n 1 || true)
if [[ $last == *-* ]]; then
	echo "Since $last, a pre-release:"
	gorelease -base="$last" || true
	echo
fi
# Without a version only what no v2 may have fails, an incompatible change
[[ -n $version || -z $final ]] || version=${final%%.*}.9999.0
gorelease ${final:+-base="$final"} ${version:+-version="$version"}
