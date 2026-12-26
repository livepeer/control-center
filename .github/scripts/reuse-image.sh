#!/usr/bin/env bash
# Usage: reuse-image.sh NAME COMMIT inputs-DIGEST
#
# When an earlier commit published the machine image NAME from the same inputs
# (image-inputs.sh), tags that image sha-COMMIT too and prints its reference.
# Prints nothing when there is none. Call it only when sha-COMMIT is missing,
# signed in to GHCR for a push.
set -euo pipefail
scripts=$(dirname -- "${BASH_SOURCE[0]}")
name=$1 commit=$2 inputs=$3
source=$("$scripts/image-ref.sh" "$name" "$inputs")
[[ -n $source ]] || exit 0
# A copy of the manifest keeps its digest; an index around it would not.
docker buildx imagetools create --prefer-index=false --tag "${source%@*}:sha-$commit" "$source" >&2
reused=$("$scripts/image-ref.sh" "$name" "$commit")
if [[ $reused != "$source" ]]; then
  echo "::error::sha-$commit is ${reused:-missing}, not the reused $source" >&2
  exit 1
fi
echo "::notice::The $name image is unchanged since an earlier commit" >&2
echo "$reused"
