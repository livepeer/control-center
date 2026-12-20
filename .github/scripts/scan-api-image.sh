#!/usr/bin/env bash
# Usage: scan-api-image.sh IMAGE true|false
#
# Scans a local API image with Trivy and lists the findings in the job
# summary. A high or critical vulnerability with a fixed release fails the
# scan when the second argument is true and is a warning otherwise. The scan
# also fails when Trivy does not finish or did not read the image's Alpine
# packages and the Go modules in controlcenter, so a scan that saw nothing
# never passes as clean.
#
# Set SARIF_FILE to also write the findings there for code scanning.
# Advisories checked by hand that do not apply go in .github/trivyignore.yaml.
set -euo pipefail

if (( $# != 2 )) || [[ -z $1 || ($2 != true && $2 != false) ]]; then
  echo '::error::usage: scan-api-image.sh IMAGE true|false' >&2
  exit 2
fi
image=$1
enforce=$2
# Outside GitHub Actions the summary goes to standard error.
summary=${GITHUB_STEP_SUMMARY:-/dev/stderr}

# Trivy comes from its immutable GitHub release, pinned by checksum; its
# GitHub Actions are not used. To update, take the new hashes from
# trivy_<version>_checksums.txt and confirm each archive with
# `gh release verify-asset v<version> <archive> -R aquasecurity/trivy`.
version=0.77.0
case $(uname -m) in
  x86_64)
    arch=64bit
    hash=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6
    ;;
  aarch64)
    arch=ARM64
    hash=fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595
    ;;
  *) echo '::error::Unsupported Trivy runner architecture.' >&2; exit 2 ;;
esac

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Export the image built or pulled by the caller. An archive never falls back
# to pulling a different image if the local reference is unavailable.
docker image save --output "$work/image.tar" "$image"
archive=trivy_${version}_Linux-$arch.tar.gz
curl --fail --silent --show-error --location --retry 3 --max-time 120 \
  "https://github.com/aquasecurity/trivy/releases/download/v$version/$archive" \
  --output "$work/$archive"
printf '%s  %s\n' "$hash" "$work/$archive" | sha256sum --check --quiet
tar -xzf "$work/$archive" -C "$work" trivy

if ! "$work/trivy" image --input "$work/image.tar" --scanners vuln --list-all-pkgs \
    --ignorefile .github/trivyignore.yaml --cache-dir "$work/cache" \
    --disable-telemetry --skip-version-check --no-progress \
    --format json --output "$work/results.json"; then
  echo '::error::Trivy did not complete the scan.' >&2
  exit 2
fi

if ! jq -e '
  def lists($name): any(.Packages[]?; .Name == $name);
  any(.Results[]?; .Class == "os-pkgs" and .Type == "alpine"
    and lists("busybox") and lists("ca-certificates"))
  and any(.Results[]?; .Class == "lang-pkgs" and .Type == "gobinary"
    and .Target == "usr/local/bin/controlcenter" and lists("stdlib")
    and any(.Packages[]?; .Name != "stdlib" and .Name != "github.com/livepeer/control-center"))
' "$work/results.json" >/dev/null; then
  echo '::error::Trivy did not read the Alpine packages and Go modules of the API image.' >&2
  exit 2
fi

# Code scanning tells alerts apart by location. Alpine findings are located
# at the archive, which is in a new temporary folder each run, so they are
# moved to the Dockerfile that installs the packages.
if [[ -n ${SARIF_FILE:-} ]] && ! {
  "$work/trivy" convert --format sarif --output "$work/results.sarif" "$work/results.json" &&
    jq --arg archive "$work/image.tar" \
      'walk(if type == "string" then split($archive) | join("deploy/Dockerfile") else . end)' \
      "$work/results.sarif" > "$work/located.sarif" &&
    mv "$work/located.sarif" "$SARIF_FILE"
}; then
  echo '::error::Could not convert the Trivy results to SARIF.' >&2
  exit 2
fi

# Advisory text is not trusted: keep only characters that are safe in a
# Markdown table.
blocking=$(jq -r --arg image "$image" '
  def clean: tostring | gsub("[^A-Za-z0-9 ._:+~/@,()-]"; "?");
  def rank: {CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3}[.Severity] // 4;
  def blocks: (.Severity == "CRITICAL" or .Severity == "HIGH") and .Status == "fixed";
  [.Results[]? | (if .Class == "os-pkgs" then "Alpine" else .Target end) as $where
    | .Vulnerabilities[]? | . + {where: $where}] as $all
  | ($all | map(select(blocks)) | length) as $blocking
  | $blocking,
    "### API image vulnerabilities",
    "",
    "Image `\($image | clean)`. Findings **\($all | length)**. High or critical with a fixed release **\($blocking)**.",
    "",
    if ($all | length) > 0 then
      "| Severity | Package | Installed | Fixed in | Advisory | Found in |",
      "| --- | --- | --- | --- | --- | --- |",
      ($all | sort_by(rank, .PkgName, .VulnerabilityID)[]
        | "| \(.Severity | clean)\(if blocks then " (blocks)" else "" end) | \(.PkgName | clean) | \(.InstalledVersion | clean) | \(.FixedVersion // "" | if . == "" then "none" else clean end) | \(.VulnerabilityID | clean) | \(.where | clean) |"),
      ""
    else empty end
' "$work/results.json" | {
  read -r count
  cat >> "$summary" || exit 1
  echo "$count"
}) && [[ $blocking =~ ^[0-9]+$ ]] || {
  echo '::error::Could not read the Trivy results.' >&2
  exit 2
}

if (( blocking > 0 )); then
  message='The API image has high or critical vulnerabilities with fixed releases. See the run summary.'
  if [[ $enforce == true ]]; then
    echo "::error::$message"
    exit 1
  fi
  echo "::warning::$message"
fi
