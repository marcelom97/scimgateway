#!/usr/bin/env bash
# Compares the Go API with the last release: api-check.sh [version] [contrib/sqlfilter]
#
# It fails when the API needs another version than the one given, or cannot
# follow the last final release. Between pre-releases the API may change, so
# what changed since the last one is only shown: it belongs in the notes.
set -euo pipefail

version=${1:-} module=${2:-}
root=$(git rev-parse --show-toplevel)
cd "$root/$module"
export GOWORK=off
gorelease() { go tool -modfile="$root/tools/go.mod" gorelease "$@"; }

last=$(git -c versionsort.suffix=- tag --list "${module:-v2.*}${module:+/v*}" --sort=-version:refname | head -n 1)
last=${last##*/}
if [[ $last == *-* && $last != "$version" ]]; then
	echo "Since $last, a pre-release:"
	gorelease -base="$last" || true
	echo
fi
gorelease ${version:+-version="$version"}
