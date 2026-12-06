#!/bin/sh
# Clone exactly one commit of a repository and verify it.
#
#   git-pinned-clone.sh <url> <40-char commit sha> <dest>
#
# Fetches only that commit (GitHub serves any reachable commit by SHA), checks
# it out detached, and fails unless HEAD is the requested commit. A moved
# branch or tag upstream can't change what gets built.
set -eu

url=$1
rev=$2
dest=$3

case "$rev" in
    *[!0-9a-f]*|"") echo "git-pinned-clone: '$rev' is not a lowercase hex commit SHA" >&2; exit 1 ;;
esac
if [ "${#rev}" -ne 40 ]; then
    echo "git-pinned-clone: need a full 40-character SHA, got '$rev'" >&2
    exit 1
fi

git init -q "$dest"
git -C "$dest" remote add origin "$url"
git -C "$dest" fetch -q --depth 1 origin "$rev"
git -C "$dest" -c advice.detachedHead=false checkout -q FETCH_HEAD

actual=$(git -C "$dest" rev-parse HEAD)
if [ "$actual" != "$rev" ]; then
    echo "git-pinned-clone: $url resolved to $actual, expected $rev" >&2
    exit 1
fi
