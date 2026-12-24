#!/usr/bin/env bash
# Install from verified release content. Presence alone is never an integrity check.

download() {
  local url="$1" target="$2" temporary
  [[ ! -f "$target" || ${3:-} == --refresh ]] || return 0
  temporary=$(mktemp "${target}.download.XXXXXX")
  curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
    --retry 4 --connect-timeout 20 --max-time 600 --output "$temporary" "$url"
  sync -- "$temporary"
  mv -fT -- "$temporary" "$target"
}

verify_sum() {
  local algorithm="$1" sum_file="$2" name="$3" directory="$4" expected
  expected=$(awk -v name="$name" '$2 == name || $2 == "*" name {print $1}' "$sum_file")
  [[ "$expected" =~ ^[a-fA-F0-9]+$ && ${#expected} -eq $(( algorithm / 4 )) ]] || die "missing or ambiguous checksum for $name"
  if ! (cd "$directory" && printf '%s  %s\n' "$expected" "$name" | "sha${algorithm}sum" --check --status); then
    log "checksum failed for $name"
    return 1
  fi
}

verified_asset() {
  local url="$1" target="$2" algorithm="$3" sums="$4" temporary
  if [[ -f "$target" ]] &&
    root_controlled "$target" -maxdepth 0 &&
    verify_sum "$algorithm" "$sums" "${target##*/}" "${target%/*}"; then
    return
  fi
  temporary=$(mktemp -d "${target}.verify.XXXXXX")
  download "$url" "$temporary/${target##*/}"
  verify_sum "$algorithm" "$sums" "${target##*/}" "$temporary" || die "upstream checksum mismatch for ${target##*/}; existing state preserved"
  mv -fT -- "$temporary/${target##*/}" "$target"
  rmdir "$temporary"
  sync -- "${target%/*}"
}

install_k3s() {
  local version="$K3S_VERSION" recorded='' reported='' release cache
  if [[ -f "$INSTALL_DIR/state/k3s-version" ]]; then
    recorded=$(cat "$INSTALL_DIR/state/k3s-version")
    version_at_least "$recorded" "$version" || die 'invalid or unsupported saved K3s version'
    version="$recorded"
  fi
  if [[ -x "$INSTALL_DIR/bin/k3s" ]]; then
    reported=$("$INSTALL_DIR/bin/k3s" --version 2>/dev/null | awk 'NR == 1 {print $3}') || reported=''
    if version_at_least "$reported" "$version"; then version="$reported"; fi
  fi
  if [[ -z "$recorded" && -z "$reported" && -d "$INSTALL_DIR/k3s/server" ]]; then
    die 'cannot establish the installed K3s version; restore state/k3s-version from a known backup before repair (no downgrade attempted)'
  fi
  if [[ -n "$reported" ]] && ! version_at_least "$reported" "$K3S_VERSION"; then
    die 'existing K3s is older than the minimum supported release or unrecognized; upgrade explicitly'
  fi
  cache="$INSTALL_DIR/download/k3s/$version"
  [[ ! -e "$cache" && ! -L "$cache" ]] || require_host_path "$cache"
  install -d -m 0700 "$cache"
  release="https://github.com/k3s-io/k3s/releases/download/${version//+/%2B}"
  download "$release/sha256sum-amd64.txt" "$cache/checksums.txt" --refresh
  verified_asset "$release/k3s" "$cache/k3s" 256 "$cache/checksums.txt"
  # Record the release before committing its binary so a missing/damaged binary
  # can be restored to that version, including after a system-upgrade job.
  printf '%s\n' "$version" | atomic_write "$INSTALL_DIR/state/k3s-version"
  if ! cmp -s "$cache/k3s" "$INSTALL_DIR/bin/k3s"; then
    printf '1\n' | atomic_write "$INSTALL_DIR/state/k3s-restart-required"
  fi
  atomic_binary "$cache/k3s" "$INSTALL_DIR/bin/k3s"
}

gvisor_matches() {
  local expected="$1" installed="$2" executable
  [[ ${installed%/*} == "$INSTALL_DIR/runtimes/gvisor" ]] || return 1
  root_controlled "$installed" || return 1
  diff -qr --no-dereference "$expected" "$installed" >/dev/null || return 1
  while IFS= read -r -d '' executable; do
    [[ -x "$installed/${executable#"$expected/"}" ]] || return 1
  done < <(find "$expected" -type f \( -perm -100 -o -perm -010 -o -perm -001 \) -print0)
}

install_gvisor() {
  local release cache staged installed=''
  release="https://github.com/google/gvisor/releases/download/$GVISOR_VERSION"
  cache="$INSTALL_DIR/download/gvisor/$GVISOR_VERSION"
  install -d -m 0700 "$cache"
  download "$release/SHA512SUMS" "$cache/checksums.txt" --refresh
  verified_asset "$release/gvisor-x86_64.tar.bz2" "$cache/gvisor-x86_64.tar.bz2" 512 "$cache/checksums.txt"
  install -d -m 0755 "$INSTALL_DIR/runtimes/gvisor"
  staged=$(mktemp -d "$INSTALL_DIR/runtimes/gvisor/$GVISOR_VERSION.XXXXXX")
  tar -xjf "$cache/gvisor-x86_64.tar.bz2" -C "$staged" --no-same-owner
  [[ -x "$staged/runsc" && -x "$staged/containerd-shim-runsc-v1" ]] || die 'gVisor release lacks executable runtime or shim'
  if [[ -L "$INSTALL_DIR/bin/runsc" ]]; then installed=$(dirname "$(readlink -f "$INSTALL_DIR/bin/runsc")"); fi
  if [[ -n "$installed" ]] && gvisor_matches "$staged" "$installed"; then
    rm -rf -- "$staged"
    staged="$installed"
  fi
  # Keep old generations for running sandboxes. Publish only a completely extracted tree.
  chmod 0755 "$staged"
  sync -- "$staged"
  atomic_symlink "$staged/runsc" "$INSTALL_DIR/bin/runsc"
  atomic_symlink "$staged/containerd-shim-runsc-v1" "$INSTALL_DIR/bin/containerd-shim-runsc-v1"
}

install_flux() {
  local release cache staged
  release="https://github.com/fluxcd/flux2/releases/download/$FLUX_VERSION"
  cache="$INSTALL_DIR/download/flux/$FLUX_VERSION"
  install -d -m 0700 "$cache"
  download "$release/flux_${FLUX_VERSION#v}_checksums.txt" "$cache/checksums.txt" --refresh
  verified_asset "$release/flux_${FLUX_VERSION#v}_linux_amd64.tar.gz" "$cache/flux_${FLUX_VERSION#v}_linux_amd64.tar.gz" 256 "$cache/checksums.txt"
  staged=$(mktemp -d "$cache/extract.XXXXXX")
  tar -xzf "$cache/flux_${FLUX_VERSION#v}_linux_amd64.tar.gz" -C "$staged" flux --no-same-owner
  atomic_binary "$staged/flux" "$INSTALL_DIR/bin/flux"
  rm -rf -- "$staged"
}

install_components() {
  install_k3s
  install_gvisor
  install_flux
  if gpu_enabled; then install_nvidia_cdi_hook; fi
  "$INSTALL_DIR/bin/k3s" check-config > "$INSTALL_DIR/logs/k3s-check-config.log" 2>&1 || {
    cat "$INSTALL_DIR/logs/k3s-check-config.log" >&2
    die 'K3s kernel configuration check failed'
  }
}

apply_flux() {
  "$INSTALL_DIR/bin/flux" install --version "$FLUX_VERSION" \
    --components "$FLUX_COMPONENTS" --export > "$INSTALL_DIR/manifests/flux/flux.yaml"
  kube apply --server-side --field-manager=livepeer-bootstrap -k "$INSTALL_DIR/manifests/flux"
  kube wait --for=condition=Established crd/externalartifacts.source.toolkit.fluxcd.io --timeout=120s
  kube -n flux-system rollout status deployment/source-controller --timeout=300s
  kube -n flux-system rollout status deployment/kustomize-controller --timeout=300s
}

invalidate_host_release() {
  local receipt="$INSTALL_DIR/volumes/installed-software/host-release.json" previous updated
  [[ -f "$receipt" ]] || return 0
  previous=$(cat -- "$receipt")
  if updated=$(jq -ec 'select(type == "object") | .invalidated = true' <<< "$previous"); then
    atomic_write "$receipt" 0644 <<< "$updated"
  else
    rm -- "$receipt"
    sync -- "${receipt%/*}"
  fi
}

record_host_release() {
  local dir="$INSTALL_DIR/volumes/installed-software" recorded_at receipt
  "$INSTALL_DIR/bin/livepeer-record-version" \
    "$INSTALL_DIR/bin/k3s" "$INSTALL_DIR/state/k3s-version" "$SCRIPT_DIR/lib/recovery.sh" "$INSTALL_DIR"
  jq -e --arg flux "$FLUX_VERSION" --arg gvisor "$GVISOR_VERSION" \
    '.flux_cli == $flux and .gvisor == $gvisor' "$dir/software.json" >/dev/null ||
    die 'could not verify the installed gVisor and Flux versions'
  require_current_host_plan
  recorded_at=$(date -u +%Y-%m-%dT%H:%M:%S.%NZ)
  [[ "$recorded_at" > "$REPAIR_AFTER" ]] || die 'waiting for the host clock to advance past the repair cutoff'
  receipt=$(jq -nc \
    --arg release "${RUNTIME_IMAGE##*@sha256:}" \
    --arg at "$recorded_at" \
    --arg flux "$FLUX_VERSION" \
    --arg gvisor "$GVISOR_VERSION" '
      {
        release: $release,
        recorded_at: $at,
        flux_cli: $flux,
        gvisor: $gvisor
      }
    ')
  atomic_write "$dir/host-release.json" 0644 <<< "$receipt"
}

wait_traefik_release() {
  local release=${RUNTIME_IMAGE##*@sha256:} attempt
  for (( attempt=0; attempt<120; attempt++ )); do
    if [[ $(kube -n kube-system get deployment traefik -o json |
      jq -r '.metadata.annotations["livepeer.io/host-release"] // ""') == "$release" ]]; then
      break
    fi
    sleep 5
  done
  (( attempt < 120 )) || die 'Traefik did not apply the host release'
  kube -n kube-system rollout status deployment/traefik --timeout=300s
}

check_host_upgrade_paths() {
  local path part target startup
  local recorder="$INSTALL_DIR/bin/livepeer-record-version"
  local recovery="$INSTALL_DIR/lib/recovery.sh"
  check_host_paths \
    state state/install-dir \
    bin lib lib/recovery.sh \
    credentials credentials/node-id \
    config config/kubeconfig.yaml config/k3s.yaml \
    download \
    download/gvisor "download/gvisor/$GVISOR_VERSION" \
    download/flux "download/flux/$FLUX_VERSION" \
    download/nvidia-toolkit "download/nvidia-toolkit/$NVIDIA_TOOLKIT_VERSION" \
    runtimes runtimes/gvisor \
    manifests manifests/flux \
    logs \
    k3s k3s/server k3s/server/manifests \
    volumes volumes/installed-software

  for path in "$INSTALL_DIR/bin/"*; do
    [[ -e "$path" || -L "$path" ]] || continue
    part=${path##*/}
    if [[ $part != runsc && $part != containerd-shim-runsc-v1 ]]; then
      require_host_path "$path"
      continue
    fi
    target=$(readlink -- "$path") || die "invalid gVisor link: $part"
    if [[ ${target##*/} != "$part" ||
          ${target%/*/*} != "$INSTALL_DIR/runtimes/gvisor" ||
          ! -f "$target" ]] ||
      ! root_controlled "${target%/*}"; then
      die "uncontrolled gVisor executable: $part"
    fi
  done

  [[ -f "$INSTALL_DIR/bin/k3s" ]] || die 'K3s binary is missing'
  startup=$(systemctl show --property=ExecStartPre --value "$UNIT")
  if [[ $startup == *"$recorder"* ]]; then
    [[ -f "$recorder" && -x "$recorder" && -f "$recovery" && -r "$recovery" ]] ||
      die 'K3s restart helpers are missing'
  fi
}

require_current_host_plan() {
  kube -n system-upgrade get plan livepeer-host-components -o json |
    jq -e \
      --arg dir "$INSTALL_DIR" \
      --arg node "$NODE_ID" \
      --arg target "$K3S_TARGET" \
      --arg image "$RUNTIME_IMAGE" \
      --arg repair "$REPAIR_AFTER" '
        .spec.upgrade |
        .image == $image and .args == [$dir, $node, $target, $image, $repair]
      ' >/dev/null ||
    die 'host upgrade was superseded'
}

require_gvisor_drained() {
  local containers tasks
  kube -n livepeer delete pod/livepeer-gvisor-smoke pod/livepeer-gpu-smoke --ignore-not-found --wait=true --timeout=120s >/dev/null
  kube get pods -A -o json | jq -e 'all(.items[];
    (.spec.runtimeClassName | IN("gvisor", "gvisor-gpu", "gvisor-gpu-video") | not) or
    .status.phase == "Failed" or .status.phase == "Succeeded")' >/dev/null ||
    die 'waiting for gVisor pods to drain'
  containers=$(timeout 30 "$INSTALL_DIR/bin/k3s" ctr -n k8s.io containers list)
  tasks=$(timeout 30 "$INSTALL_DIR/bin/k3s" ctr -n k8s.io tasks list -q)
  printf '%s\n' "$containers" | awk -v tasks="$tasks" '
    BEGIN { split(tasks, ids, "\n"); for (i in ids) live[ids[i]]=1 }
    $3 == "io.containerd.runsc.v1" && $1 in live { exit 1 }
  ' || die 'waiting for host runsc tasks to stop'
}

restore_http_source() {
  local checkpoint="$1" saved live rollback
  [[ -f "$checkpoint" ]] || return 0
  saved=$(jq -ec '
    select(
      (.uid | type) == "string" and
      (.previous | type) == "object" and
      (.attempted | type) == "object"
    )
  ' "$checkpoint") ||
    die 'cannot validate the saved HTTP source rollback template'
  live=$(kube -n flux-system get deployment livepeer-http-source -o json)
  if jq -e --argjson saved "$saved" '
    .metadata.uid == $saved.uid and .spec.template == $saved.attempted
  ' <<< "$live" >/dev/null; then
    rollback=$(jq -c '[
      {op: "test", path: "/metadata/uid", value: .uid},
      {op: "test", path: "/spec/template", value: .attempted},
      {op: "replace", path: "/spec/template", value: .previous}
    ]' <<< "$saved")
    kube -n flux-system patch deployment livepeer-http-source --type=json --patch "$rollback"
    kube -n flux-system rollout status deployment/livepeer-http-source --timeout=300s
  fi
  rm -- "$checkpoint"
}

upgrade_http_source() {
  local checkpoint="$1" update before preview after pod deadline rollback
  kube -n system-upgrade get job "$LIVEPEER_UPGRADE_JOB" -o json |
    jq -e '(.status.startTime | fromdateiso8601) + .spec.activeDeadlineSeconds - now > 720' >/dev/null ||
    die 'waiting for a Job with enough time to switch and restore the HTTP source'
  before=$(kube -n flux-system get deployment livepeer-http-source -o json)
  update=$(jq -c \
    --arg image "$RUNTIME_IMAGE" \
    --arg dir "$INSTALL_DIR/volumes/installed-software" '
      {
        metadata: {resourceVersion: .metadata.resourceVersion},
        spec: {
          template: {
            spec: {
              containers: [{
                name: "livepeer-http-source",
                image: $image,
                volumeMounts: [{
                  name: "installed-software",
                  mountPath: "/installed-software",
                  readOnly: true
                }]
              }],
              volumes: [{
                name: "installed-software",
                hostPath: {
                  path: $dir,
                  type: "DirectoryOrCreate"
                }
              }]
            }
          }
        }
      }
    ' <<< "$before")
  preview=$(kube -n flux-system patch deployment livepeer-http-source --type=strategic --patch "$update" --dry-run=server -o json)
  rollback=$(jq -ec --argjson before "$before" '
    {
      uid: $before.metadata.uid,
      previous: $before.spec.template,
      attempted: .spec.template
    }
  ' <<< "$preview")
  atomic_write "$checkpoint" <<< "$rollback"
  deadline=$(( SECONDS + 300 ))
  kube -n flux-system patch deployment livepeer-http-source --type=strategic --patch "$update"
  while (( SECONDS < deadline )); do
    if after=$(kube --request-timeout=5s -n flux-system get deployment livepeer-http-source -o json); then
      jq -e --slurpfile saved "$checkpoint" '
        .metadata.uid == $saved[0].uid and .spec.template == $saved[0].attempted
      ' <<< "$after" >/dev/null || die 'HTTP source replacement was superseded'
      if jq -e '
        .metadata.generation == .status.observedGeneration and
        .status.replicas == 1 and .status.updatedReplicas == 1 and .status.readyReplicas == 1
      ' <<< "$after" >/dev/null &&
        pod=$(kube --request-timeout=5s -n flux-system get pods -l app=livepeer-http-source -o json |
          jq -er --arg image "$RUNTIME_IMAGE" '[
            .items[] | select(.metadata.deletionTimestamp == null and any(.spec.containers[]; .image == $image) and
              any(.status.conditions[]?; .type == "Ready" and .status == "True")) | .metadata.name
          ] | select(length == 1) | .[0]') &&
        kube --request-timeout=5s get --raw="/api/v1/namespaces/flux-system/pods/$pod:8080/proxy/published" >/dev/null 2>&1; then
        rm -- "$checkpoint"
        return
      fi
    fi
    sleep 5
  done
  restore_http_source "$checkpoint"
  die 'replacement HTTP source failed to publish'
}

upgrade_host_components() {
  local K3S_TARGET="$3" REPAIR_AFTER="$5"
  local node plan running release checkpoint
  INSTALL_DIR=$1
  NODE_ID=$2
  RUNTIME_IMAGE=$4
  checkpoint="$INSTALL_DIR/state/host-source-template.json"
  [[ "$NODE_ID" =~ ^[a-z2-7]{26}$ && "$RUNTIME_IMAGE" =~ ^[a-zA-Z0-9./:_-]+@sha256:[a-f0-9]{64}$ ]] ||
    die 'invalid host upgrade identity'
  lock_installation
  check_host_upgrade_paths
  export K3S_DATA_DIR="$INSTALL_DIR/k3s"
  managed_installation && [[ $(cat "$INSTALL_DIR/credentials/node-id") == "$NODE_ID" ]] ||
    die 'the host upgrade belongs to another enrollment'
  [[ ! -e "$INSTALL_DIR/state/credential-transition.json" ]] ||
    die 'waiting for the interrupted credential transition to finish'
  require_current_host_plan
  restore_http_source "$checkpoint"
  release=${RUNTIME_IMAGE##*@sha256:}
  if jq -e \
    --arg release "$release" \
    --arg repair "$REPAIR_AFTER" \
    --slurpfile installed "$INSTALL_DIR/volumes/installed-software/software.json" '
    (.recorded_at |
      capture("\\A(?<whole>[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})\\.(?<fraction>[0-9]{9})Z\\z")
    ) as $at |
    ($at.whole + "Z" | fromdateiso8601) as $epoch |
    ([$repair, "0001-01-01T00:00:00.000000000Z"] | max) as $cutoff |
    ("0." + $at.fraction | tonumber) as $fraction |
    ($epoch | strftime("%Y-%m-%dT%H:%M:%S")) == $at.whole and
    ($epoch + $fraction) <= now + 5 and
    .release == $release and
    .recorded_at > $cutoff and
    .invalidated != true and
    .flux_cli == $installed[0].flux_cli and
    .gvisor == $installed[0].gvisor
  ' "$INSTALL_DIR/volumes/installed-software/host-release.json" >/dev/null 2>&1; then
    return
  fi
  node=$(kube get nodes -l "livepeer.io/node-id=$NODE_ID" -o json |
    jq -ec '.items | select(length == 1) | .[0] | select(.spec.unschedulable != true)
           | select(any(.status.conditions[]; .type == "Ready" and .status == "True"))') ||
    die 'waiting for the node to be ready and schedulable'
  running=$(jq -r '.status.nodeInfo.kubeletVersion' <<< "$node")
  version_at_least "$running" "$K3S_TARGET" || die "waiting for K3s $K3S_TARGET to be ready"
  plan=$(kube -n system-upgrade get plan livepeer-k3s -o json)
  jq -e --arg version "${K3S_TARGET//+/-}" --argjson node "$node" '
    (.spec.upgrade.image // "" | contains("@sha256:") | not) or
    (.status.latestVersion == $version and (.status.applying // [] | length) == 0 and
      .status.latestHash != null and .status.latestHash == $node.metadata.labels["plan.upgrade.cattle.io/livepeer-k3s"])
  ' <<< "$plan" >/dev/null || die 'waiting for the K3s upgrade Job to finish'
  require_gvisor_drained
  require_current_host_plan
  invalidate_host_release
  install_gvisor
  # GPU machines get the GPU handlers' settings and CDI hook of this release.
  # Their containerd handlers come only from a bootstrap run with --gpu.
  update_gpu_runtime
  install_flux
  CONFIG_URL='' copy_templates "$SCRIPT_DIR/manifests/flux" "$INSTALL_DIR/manifests/flux"
  apply_flux
  CONFIG_URL='' render_template "$SCRIPT_DIR/config/traefik.yaml" "$INSTALL_DIR/k3s/server/manifests/livepeer-traefik-config.yaml"
  wait_traefik_release
  gvisor_smoke_test
  # A failed test withdraws the GPUs, which a superseded release must not do.
  require_current_host_plan
  update_gpu_smoke_test
  require_current_host_plan
  install -d -m 0755 "$INSTALL_DIR/volumes/installed-software"
  upgrade_http_source "$checkpoint"
  atomic_binary "$SCRIPT_DIR/lib/record-version.sh" "$INSTALL_DIR/bin/livepeer-record-version"
  printf '%s\n' "$RUNTIME_IMAGE" | atomic_write "$INSTALL_DIR/state/runtime-image"
  record_host_release
}
