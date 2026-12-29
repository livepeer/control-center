#!/usr/bin/env bash
# Usage: image-inputs.sh runtime
#        image-inputs.sh NAME VALUE...
#
# Prints a digest of what a machine image is built from, so that a commit which
# changes none of it can reuse the image of an earlier one. Machines drain and
# restart their workloads when these images change.
#
# runtime: the committed files that runtime/Dockerfile can copy, with their
# modes. Tests and documentation do not end up in the image. A file that is
# listed without need only costs a rebuild; one that is missing would keep a
# change from the machines, so new directories count until excluded here.
# NAME: the runtime/services Dockerfile of that image and the given values,
# such as the images it starts from. Those Dockerfiles copy no other file.
set -euo pipefail

# Raise this to rebuild the machine images without another change: when
# publish.yml builds or labels them differently, or for a newer base image.
# Every machine then drains with the next release.
recipe=1

cd -- "$(git rev-parse --show-toplevel)"

fail() {
  echo "::error::image-inputs.sh: $*" >&2
  exit 2
}
files() { git ls-tree -r HEAD -- "$@"; }

case ${1:-} in
  runtime)
    [[ $# -eq 1 ]] || fail 'runtime takes no values'
    list=$(files go.mod go.sum schema secrets runtime |
      awk -F '\t' '$2 !~ /_test\.go$|\.md$|^runtime\/(tests|services)\//')
    [[ $list == *$'\truntime/Dockerfile\n'* && $list == *$'\tgo.mod\n'* ]] || fail 'the Runtime sources are missing'
    ;;
  connector | node)
    [[ $# -ge 2 ]] || fail "$1 needs the image that it starts from"
    dockerfile=runtime/services/Dockerfile.node
    [[ $1 == node ]] || dockerfile=runtime/services/Dockerfile.tunnel
    list=$(files "$dockerfile" "$dockerfile.dockerignore")
    [[ -n $list ]] || fail "$dockerfile is missing"
    for value in "${@:2}"; do
      [[ -n $value && $value != *$'\n'* ]] || fail "$1 has an empty value or one with a line break"
      list+=$'\n'"value $value"
    done
    ;;
  *) fail "unknown machine image '${1:-}'" ;;
esac
printf '%s %s %s\n' "$recipe" "$1" "$list" | sha256sum | cut -d' ' -f1
