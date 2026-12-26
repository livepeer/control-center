#!/usr/bin/env bash
# Usage: reuse-image.sh NAME COMMIT inputs-DIGEST
#
# Prints the reference of the machine image NAME for COMMIT, or nothing when it
# has to be built. An image that an earlier commit published from the same
# inputs (image-inputs.sh) is tagged sha-COMMIT too. An image of COMMIT whose
# inputs tag is missing, because its publish stopped in between, gets the tag,
# so that later commits find it. Needs to be signed in to GHCR for a push.
set -euo pipefail
scripts=$(dirname -- "${BASH_SOURCE[0]}")
name=$1 commit=$2 inputs=$3

# A copy of the manifest keeps its digest; an index around it would not.
tag() { # REFERENCE TAG
  docker buildx imagetools create --prefer-index=false --tag "${1%@*}:$2" "$1" >&2
}

published=$("$scripts/image-ref.sh" "$name" "$commit")
source=$("$scripts/image-ref.sh" "$name" "$inputs")
if [[ -n $published ]]; then
  # Images from before the label cannot be reused.
  label=$(docker buildx imagetools inspect "$published" --format '{{json .Image}}' |
    jq -r '.config.Labels["io.livepeer.image.inputs"] // empty')
  if [[ -z $source && inputs-$label == "$inputs" ]]; then
    tag "$published" "$inputs"
  fi
  echo "$published"
  exit 0
fi
[[ -n $source ]] || exit 0
tag "$source" "sha-$commit"
reused=$("$scripts/image-ref.sh" "$name" "$commit")
if [[ $reused != "$source" ]]; then
  echo "::error::sha-$commit is ${reused:-missing}, not the reused $source" >&2
  exit 1
fi
echo "::notice::The $name image is unchanged since an earlier commit" >&2
echo "$reused"
