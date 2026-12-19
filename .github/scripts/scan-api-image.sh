#!/usr/bin/env bash
set -euo pipefail

if (( $# != 2 )) || [[ -z $1 || ($2 != true && $2 != false) ]]; then
  echo '::error::usage: scan-api-image.sh IMAGE true|false' >&2
  exit 2
fi
image=$1
enforce=$2
version=v2.8.0
case $(uname -m) in
  x86_64)
    arch=amd64
    hash=8ef2f8645e489d8801cfa658c6e7baca2a51e8972170a09e80bedd4ccb768494
    ;;
  aarch64)
    arch=arm64
    hash=ec0fa80a543d7d932b9dbc2e8dab5ccf683a10ca236dde51070509bb04a43f63
    ;;
  *) echo '::error::Unsupported OSV-Scanner runner architecture.' >&2; exit 2 ;;
esac

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Export the image built or pulled by the caller. An archive never falls back
# to pulling a different image if the local reference is unavailable.
docker image save --output "$work/image.tar" "$image"
curl --fail --silent --show-error --location --retry 3 --max-time 90 \
  "https://github.com/google/osv-scanner/releases/download/$version/osv-scanner_linux_$arch" \
  --output "$work/osv-scanner"
printf '%s  %s\n' "$hash" "$work/osv-scanner" | sha256sum --check
chmod +x "$work/osv-scanner"

status=0
"$work/osv-scanner" scan image --archive --all-packages --all-vulns --verbosity error \
  --x-disable-plugins baseimage --format json --output-file "$work/results.json" \
  "$work/image.tar" 2>"$work/errors" || status=$?
# OSV-Scanner can return 1 for findings even when a lookup failed.
if [[ $status != 0 && $status != 1 || -s $work/errors ]]; then
  sed 's/^/OSV-Scanner: /' "$work/errors" >&2
  echo "::error::OSV-Scanner did not complete (exit $status)." >&2
  exit 2
fi

go -C tools/osv-image build -mod=readonly -o "$work/check-osv-image" .
status=0
"$work/check-osv-image" "$work/results.json" >> "$GITHUB_STEP_SUMMARY" || status=$?
case $status in
  0) ;;
  1)
    if [[ $enforce == true ]]; then
      echo '::error::The API image has high or critical vulnerabilities with applicable fixes. See the run summary.'
      exit 1
    fi
    echo '::warning::The API image has high or critical vulnerabilities with applicable fixes. See the run summary.'
    ;;
  *) echo '::error::Could not evaluate the OSV-Scanner results.' >&2; exit 2 ;;
esac
