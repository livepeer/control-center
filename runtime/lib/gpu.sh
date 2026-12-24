#!/usr/bin/env bash
# NVIDIA GPU support. Sourced by bootstrap-livepeer.sh.
#
# Operators install and hold the NVIDIA driver. Runtime checks it and sets up
# the sandbox: GPU apps run under gVisor's nvproxy, which accepts only the
# driver versions listed for its release in gvisor/nvidia-drivers.json.

# gpu_enabled reports whether this run sets up GPU support: --gpu or --no-gpu,
# else the choice an earlier run saved.
gpu_enabled() {
  case ${GPU_REQUEST:-} in
    1) return 0 ;;
    0) return 1 ;;
  esac
  gpu_saved
}

gpu_saved() { [[ -f "$INSTALL_DIR/state/gpu" && "$(cat -- "$INSTALL_DIR/state/gpu")" == 1 ]]; }

# gpu_handlers_present reports whether containerd already has the GPU handlers.
gpu_handlers_present() {
  local config="$INSTALL_DIR/k3s/agent/etc/containerd/config-v3.toml.tmpl"
  [[ -f $config ]] && grep -Fq '.runtimes.runsc-gpu]' "$config"
}

# gpu_turning_on reports whether this run adds the GPU handlers, where the
# stricter checks apply. Later runs of a GPU host, and credential refreshes and
# re-enrollments, which never add them, only warn about GPU problems.
gpu_turning_on() { [[ -z ${CREDENTIAL_TRANSITION:-} ]] && gpu_enabled && ! gpu_handlers_present; }

# GPU_CHECK_FAILED is 1 when this run's GPU check only warned; the run then
# withdraws the gpu host feature.
GPU_CHECK_FAILED=0
# GPU_STRICT is 1 when this run checks GPUs strictly: a failed GPU smoke test
# then stops it too.
GPU_STRICT=0
# GPU_WITHDRAW_REASON says why a run that only warned does not offer GPUs.
GPU_WITHDRAW_REASON=check_failed

# preflight_gpu runs the GPU check, as a warning for a host that already
# offers GPUs unless --gpu asks for it again.
preflight_gpu() {
  if [[ ${GPU_REQUEST:-} == 1 ]]; then
    GPU_STRICT=1
    if ! (die() { log "error: $*"; exit 1; }; check_gpu); then
      # A host that already offers GPUs stops offering them; --check-only
      # changes nothing.
      if (( ! ${CHECK_ONLY:-0} )); then withdraw_after_failed_check; fi
      die 'the GPU check failed; fix the error above, then rerun with --gpu'
    fi
  elif gpu_turning_on; then
    GPU_STRICT=1
    # An earlier --gpu run saved the choice but stopped before adding the handlers.
    if ! (die() { log "error: $*"; exit 1; }; check_gpu); then
      die 'an earlier run turned GPU support on but did not finish; fix the error above, or rerun with --no-gpu'
    fi
  elif gpu_enabled; then
    # A subshell, so that a failed check ends only the check.
    if ! (die() { log "warning: $*"; exit 1; }; check_gpu); then
      GPU_CHECK_FAILED=1
      log 'warning: GPU apps cannot run on this host until the GPU check passes; fix the warning above, or rerun with --no-gpu'
    elif gpu_smoke_failed_last; then
      # Only --gpu tries again, so that reruns do not offer a broken host.
      GPU_CHECK_FAILED=1 GPU_WITHDRAW_REASON=smoke_failed
      log "warning: the last GPU smoke test failed (see $INSTALL_DIR/logs/gpu-smoke.log), so this host does not offer GPUs; fix the cause, then rerun with --gpu"
    fi
  elif [[ -z ${GPU_REQUEST:-} ]]; then
    gpu_hint
  fi
}

# gpu_offered reports whether this run records the gpu host feature.
gpu_offered() { gpu_enabled && (( ! GPU_CHECK_FAILED )); }

gpu_smoke_failed_last() {
  [[ -f "$INSTALL_DIR/logs/gpu-smoke.log" ]] && [[ "$(head -c 7 -- "$INSTALL_DIR/logs/gpu-smoke.log")" == 'failed ' ]]
}

# Tests replace these to read a fake host.
gpu_sys() { printf '/sys'; }
gpu_dev() { printf '/dev'; }
gpu_proc() { printf '/proc'; }
char_device() { [[ -c $1 ]]; }

# withdraw_after_failed_check withdraws the gpu feature of an installation that
# offers GPUs after --gpu's check fails. Its own failures only warn, so the run
# still ends with the GPU check's guidance.
withdraw_after_failed_check() {
  local status
  run_checked status withdraw_gpu_feature_or_warn
  (( status == 0 )) || log 'warning: this host may still offer GPUs to Control Center; rerun with --gpu'
}

withdraw_gpu_feature_or_warn() {
  # shellcheck disable=SC2329 # the checks below call it.
  die() { log "warning: $*"; exit 1; }
  check_host_paths state state/install-dir
  managed_installation || exit 0
  log 'The GPU check failed; withdrawing the gpu host feature.'
  lock_installation 120
  check_host_paths volumes volumes/installed-software volumes/installed-software/host-features.json \
    volumes/installed-software/gpu.json
  withdraw_gpu_feature
}

# run_checked runs a function in a subshell with errexit on, stores its exit
# status in the variable named by $1, and keeps the caller's errexit setting.
# The caller's ERR trap, such as bootstrap's diagnostics, is suspended
# meanwhile: a failure here is the caller's to handle.
run_checked() {
  local -n result=$1
  local errexit=0 errtrap
  [[ $- == *e* ]] && errexit=1
  errtrap=$(trap -p ERR)
  trap - ERR
  set +e
  (set -e; "${@:2}")
  # shellcheck disable=SC2034 # result names the caller's variable.
  result=$?
  if (( errexit )); then set -e; fi
  if [[ -n $errtrap ]]; then eval "$errtrap"; fi
}

# gpu_sandboxes prints the PID of each running gVisor sandbox with nvproxy on
# in a Kubernetes Pod; bootstrap refuses hosts with another Kubernetes, so these
# are this K3s's. They outlive a stopped K3s, whose unit kills only its main
# process, and the Pods they ran for.
gpu_sandboxes() {
  local proc arg nvproxy
  local -a args
  for proc in "$(gpu_proc)"/[0-9]*; do
    mapfile -d '' -t args 2>/dev/null < "$proc/cmdline" || continue
    [[ ${args[0]:-} == runsc-sandbox ]] || continue
    grep -q '/kubepods' "$proc/cgroup" 2>/dev/null || continue
    # runsc's global flags come before its subcommand. Go's flag package takes
    # the last value, and ParseBool's spellings of true.
    nvproxy=false
    for arg in "${args[@]:1}"; do
      [[ $arg == -* && $arg != -- ]] || break
      case $arg in
        --nvproxy|-nvproxy) nvproxy=true ;;
        --nvproxy=*|-nvproxy=*) nvproxy=${arg#*=} ;;
      esac
    done
    case $nvproxy in
      1|t|T|true|TRUE|True) printf '%s\n' "${proc##*/}" ;;
    esac
  done
}

# nvidia_gpus prints the PCI address of each NVIDIA display or 3D controller,
# leaving out SR-IOV virtual functions, as Runtime's GPU report does.
nvidia_gpus() {
  local device vendor class
  for device in "$(gpu_sys)"/bus/pci/devices/*; do
    [[ -r $device/vendor && -r $device/class && ! -e $device/physfn ]] || continue
    read -r vendor < "$device/vendor" || continue
    read -r class < "$device/class" || continue
    if [[ $vendor == 0x10de && ( $class == 0x0300* || $class == 0x0302* ) ]]; then
      printf '%s\n' "${device##*/}"
    fi
  done
}

# nvidia_library_version prints the version of the x86-64 library that the
# dynamic linker loads for a name such as libcuda.so.1. ld.so takes the first
# cache entry and, if its file is gone, searches only the default directories,
# so this reads the first entry; NVIDIA installs none in glibc-hwcaps
# directories, so their entries are left out. It returns 1 when there is none,
# 2 when its file is gone and ldconfig needs to run, 3 when the file name
# carries no version, and 4 when ldconfig -p fails.
nvidia_library_version() {
  local listing path name prefix="${1%.1}." version
  listing=$(ldconfig -p) || return 4
  path=$(awk -v name="$1" '$1 == name && /x86-64/ && !/hwcap:/ {print $NF; exit}' <<< "$listing")
  [[ -n $path ]] || return 1
  # readlink -f also resolves a link to a library that is gone.
  name=$(readlink -f -- "$path") && [[ -f $name ]] || return 2
  name=${name##*/}
  [[ $name == "$prefix"* ]] || return 3
  version=${name#"$prefix"}
  [[ $version =~ ^[0-9]+\.[0-9]+(\.[0-9]+)?$ ]] || return 3
  printf '%s\n' "$version"
}

# nvidia_module_version prints the loaded NVIDIA kernel module's version, or
# fails when none is loaded or its version is unreadable.
nvidia_module_version() {
  local version=''
  read -r version 2>/dev/null < "$(gpu_sys)/module/nvidia/version" || true
  [[ $version =~ ^[0-9]+\.[0-9]+(\.[0-9]+)?$ ]] || return 1
  printf '%s\n' "$version"
}

# library_problem stops on a linker cache problem that reinstalling the driver
# would not fix.
library_problem() {
  case $2 in
    2) die "the linker cache names a deleted file for $1; run ldconfig" ;;
    3) die "cannot read the version of $1 from ldconfig -p; it should link to a file such as ${1%.1}.<driver version>; run ldconfig or reinstall the driver's libraries" ;;
    4) die 'ldconfig -p failed; rebuild the linker cache with ldconfig' ;;
  esac
}

# gvisor_supports_driver compares versions as runsc does, a missing patch
# counting as 0.
gvisor_supports_driver() {
  jq -e --arg version "$1" '
    def parts: split(".") | map(tonumber) | (. + [0])[0:3];
    ($version | parts) as $want | any(.nvidia_drivers[]; parts == $want)
  ' "$SCRIPT_DIR/gvisor/nvidia-drivers.json" >/dev/null
}

# check_gpu is the read-only GPU readiness check. Each failure says what to
# fix; it never installs or loads anything.
check_gpu() {
  local sys dev tool address driver bound=0 version library found status nodes=0 node branch supported
  local -a gpus
  sys=$(gpu_sys)
  dev=$(gpu_dev)
  for tool in dpkg-deb ldconfig; do
    command -v "$tool" >/dev/null || die "missing command: $tool; GPU support needs it"
  done
  # K3s adds a containerd handler for each NVIDIA runtime it finds, and those
  # run Pods outside gVisor. The app policy rejects them, but they need not exist.
  for tool in nvidia-container-runtime nvidia-container-runtime.cdi nvidia-container-runtime-experimental \
    /usr/local/nvidia/toolkit/nvidia-container-runtime /usr/local/nvidia/toolkit/nvidia-container-runtime.cdi \
    /usr/local/nvidia/toolkit/nvidia-container-runtime-experimental; do
    if command -v "$tool" >/dev/null; then
      log "warning: $tool is installed, so K3s adds an nvidia handler that runs Pods outside gVisor; Runtime needs none of NVIDIA's container toolkit packages, so remove them"
      break
    fi
  done
  mapfile -t gpus < <(nvidia_gpus)
  (( ${#gpus[@]} )) || die 'GPU support needs an NVIDIA GPU, and none is on the PCI bus'
  [[ -r $sys/module/nvidia/version ]] ||
    die 'the NVIDIA kernel module is not loaded; install the NVIDIA driver, then reboot or run modprobe nvidia'
  for address in "${gpus[@]}"; do
    driver=$(readlink -- "$sys/bus/pci/devices/$address/driver") || driver=''
    driver=${driver##*/}
    if [[ $driver == nvidia ]]; then
      bound=$((bound + 1))
    else
      log "warning: GPU $address uses ${driver:-no} driver, not the NVIDIA driver, so apps cannot use it"
    fi
  done
  (( bound )) || die 'no GPU uses the NVIDIA driver; unbind other drivers such as nouveau or vfio-pci and reboot'
  version=$(nvidia_module_version) || die "cannot read the NVIDIA driver version from $sys/module/nvidia/version"
  branch=${version%%.*}
  for library in libcuda.so.1 libnvidia-ml.so.1; do
    status=0
    found=$(nvidia_library_version "$library") || status=$?
    library_problem "$library" "$status"
    (( status == 0 )) || die "$library is missing; install the user-space libraries of NVIDIA driver $version"
    [[ $found == "$version" ]] ||
      die "$library is from NVIDIA driver $found, but the loaded kernel module is $version; reboot to load the installed driver"
  done
  # The video handler offers NVENC and NVDEC, which these libraries provide.
  for library in libnvidia-encode.so.1 libnvcuvid.so.1; do
    status=0
    found=$(nvidia_library_version "$library") || status=$?
    library_problem "$library" "$status"
    [[ $found == "$version" ]] && continue
    if [[ -n $found ]]; then found="is from driver $found but must match $version"; else found='is missing'; fi
    die "$library $found; install NVENC and NVDEC for driver $version (on Ubuntu, libnvidia-encode-$branch and libnvidia-decode-$branch, with -server for server drivers)"
  done
  jq -e --arg gvisor "$GVISOR_VERSION" '.gvisor == $gvisor' "$SCRIPT_DIR/gvisor/nvidia-drivers.json" >/dev/null ||
    die "the bundled NVIDIA driver list is not for gVisor $GVISOR_VERSION; use a complete bootstrap release"
  if ! gvisor_supports_driver "$version"; then
    supported=$(jq -r --arg branch "$branch." '[.nvidia_drivers[] | select(startswith($branch))] | join(", ")' \
      "$SCRIPT_DIR/gvisor/nvidia-drivers.json")
    die "NVIDIA driver $version is not supported by gVisor $GVISOR_VERSION, which runs apps; install and hold a supported driver${supported:+ (branch $branch: $supported)}"
  fi
  [[ -d $sys/module/nvidia_uvm ]] ||
    die 'the nvidia-uvm kernel module is not loaded; run modprobe nvidia-uvm and list it in /etc/modules-load.d so it loads at boot'
  for node in nvidiactl nvidia-uvm; do
    char_device "$dev/$node" || die "$dev/$node is missing; run nvidia-modprobe -u -c 0 as root to create the NVIDIA device nodes"
  done
  for node in "$dev"/nvidia[0-9]*; do
    if [[ ${node##*/} =~ ^nvidia[0-9]+$ ]] && char_device "$node"; then nodes=$((nodes + 1)); fi
  done
  (( nodes >= bound )) ||
    die "found $nodes of $bound GPU device nodes ($dev/nvidiaN); run nvidia-smi as root once to create them"
  log "GPU ready: $bound NVIDIA GPU(s), driver $version, which gVisor $GVISOR_VERSION supports."
}

# gpu_hint points operators at --gpu when a host has a GPU it does not offer.
gpu_hint() {
  [[ -n $(nvidia_gpus) ]] || return 0
  log 'This host has an NVIDIA GPU. To let apps use it, rerun with --gpu; see the GPU section of the Runtime README.'
}

# apply_gpu_choice runs before an installation run changes anything. It saves
# --gpu or --no-gpu for reruns and host updates. Turning GPU support off, or a
# failed GPU check, withdraws the gpu host feature at once, so Control Center
# stops delivering GPU workloads; record_host_features adds it back after a
# run that offers GPUs succeeds.
apply_gpu_choice() {
  if gpu_enabled; then
    printf '1\n' | atomic_write "$INSTALL_DIR/state/gpu" 0644
  else
    # Refuse before forgetting anything, so a refused --no-gpu changes nothing.
    if gpu_handlers_present; then require_no_gpu_pods; fi
    rm -f -- "$INSTALL_DIR/state/gpu"
  fi
  gpu_offered || withdraw_gpu_feature "$GPU_WITHDRAW_REASON"
}

# withdraw_gpu_feature stops offering GPUs, and records why: GPU support is
# off, or the reason given (check_failed by default) for a host whose saved
# choice is on. The reason is written first, so that a report between the two
# writes never shows GPUs offered without the feature.
withdraw_gpu_feature() {
  local record="$INSTALL_DIR/volumes/installed-software/host-features.json" updated
  if gpu_saved; then record_gpu_support withdrawn "${1:-check_failed}"; else record_gpu_support off; fi
  if [[ -f $record ]] && updated=$(jq -ec 'select(.features.gpu != null) | del(.features.gpu)' "$record"); then
    atomic_write "$record" 0644 <<< "$updated"
  fi
}

# record_gpu_support writes installed-software/gpu.json, which Runtime reports
# to Control Center: GPU support off, offered or withdrawn and why, and the
# last GPU smoke test's outcome with its time, which stays until a new test
# replaces it. A run before the directory exists has nothing to report yet.
# Only the status page depends on it, so a failed write only warns.
record_gpu_support() {
  local dir="$INSTALL_DIR/volumes/installed-software" smoke='' at='' _ record status
  [[ -d $dir ]] || return 0
  if [[ -f "$INSTALL_DIR/logs/gpu-smoke.log" ]]; then
    read -r smoke at _ < "$INSTALL_DIR/logs/gpu-smoke.log" || true
    at=${at%:}
    if [[ ! $smoke =~ ^(passed|skipped|failed)$ || ! $at =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$ ]]; then
      smoke='' at=''
    fi
  fi
  record=$(jq -nc --arg at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --arg state "$1" --arg reason "${2:-}" --arg smoke "$smoke" --arg smoke_at "$at" '
    {recorded_at: $at, state: $state} + (if $reason == "" then {} else {reason: $reason} end) +
    (if $smoke == "" then {} else {smoke: $smoke, smoke_at: $smoke_at} end)') || record=''
  status=1
  # run_checked keeps errexit on inside atomic_write, so a failed step never
  # moves a partial file into place.
  if [[ -n $record ]]; then run_checked status atomic_write "$dir/gpu.json" 0644 <<< "$record"; fi
  if (( status != 0 )); then
    rm -f -- "$dir"/gpu.json.tmp.* || true
    # The old record may still say offered after a withdrawal; without it, the
    # status page falls back to what an older bootstrap shows. A new record
    # already in place, when only the final sync failed, stays.
    if [[ -z $record || $(cat -- "$dir/gpu.json" 2>/dev/null || true) != "$record" ]]; then
      rm -f -- "$dir/gpu.json" || true
    fi
    log 'warning: could not record the GPU support for Control Center'
  fi
}

# gpu_feature_recorded reports whether the host offers GPUs to Control Center.
gpu_feature_recorded() {
  jq -e '.features.gpu >= 1' "$INSTALL_DIR/volumes/installed-software/host-features.json" >/dev/null 2>&1
}

# gpu_status describes GPU support for --status.
gpu_status() {
  if ! gpu_saved; then
    printf 'off'
  elif gpu_feature_recorded; then
    printf 'on'
  elif gpu_smoke_failed_last; then
    printf 'on, but not offered to Control Center: the last GPU smoke test failed; fix the cause, then rerun with --gpu'
  else
    printf 'on, but not offered to Control Center until an installation run passes the GPU check and smoke test'
  fi
}

# require_no_gpu_pods stops --no-gpu from removing the handlers under GPU Pods.
# A host that cannot start K3s can still turn GPU support off once no GPU
# sandbox runs.
require_no_gpu_pods() {
  local running
  if systemctl is-active --quiet "$UNIT"; then
    # An interrupted run can leave its smoke Pod waiting for a GPU.
    kube -n livepeer delete pod/livepeer-gpu-smoke --ignore-not-found --wait=true --timeout=60s >/dev/null ||
      die 'cannot delete the GPU smoke test Pod; check that K3s is healthy, then rerun with --no-gpu'
    running=$(kube get pods -A -o json | jq -r '[.items[] |
      select(.spec.runtimeClassName | IN("gvisor-gpu", "gvisor-gpu-video")) |
      select(.status.phase != "Failed" and .status.phase != "Succeeded") |
      .metadata.namespace + "/" + .metadata.name] | join(", ")') ||
      die 'cannot list Pods to check that no GPU Pods run; start K3s, then rerun with --no-gpu'
    [[ -z $running ]] ||
      die "GPU Pods still run ($running); stop their apps, then rerun with --no-gpu"
  fi
  # A sandbox can take a few seconds to stop after its Pod.
  for _ in {1..15}; do
    running=$(gpu_sandboxes | tr '\n' ' ')
    [[ -n $running ]] || return 0
    sleep 2
  done
  die "GPU sandboxes still run without running GPU Pods (PIDs ${running% }); if GPU Pods just finished, delete them and rerun with --no-gpu; otherwise stop those processes or reboot first"
}

# The GPU handlers share runsc and the gVisor network with the gvisor class and
# turn nvproxy on. runsc reads these files whenever a sandbox starts, so they
# change without a K3s restart.
render_gpu_runtime() {
  # Host updates have no configuration URL, and these files do not use it.
  CONFIG_URL='' render_template "$SCRIPT_DIR/config/runsc-gpu.toml" "$INSTALL_DIR/config/runsc-gpu.toml"
  CONFIG_URL='' render_template "$SCRIPT_DIR/config/runsc-gpu-video.toml" "$INSTALL_DIR/config/runsc-gpu-video.toml"
}

remove_gpu_runtime() {
  rm -f -- "$INSTALL_DIR/config/runsc-gpu.toml" "$INSTALL_DIR/config/runsc-gpu-video.toml" "$INSTALL_DIR/bin/nvidia-cdi-hook"
  rm -rf -- "$INSTALL_DIR/download/nvidia-toolkit"
}

# install_nvidia_cdi_hook installs the hook that the device plugin's CDI specs
# run when a GPU container starts. Only that binary is taken from NVIDIA's
# toolkit release: installing the toolkit's packages would also make K3s add
# an nvidia containerd handler outside gVisor.
install_nvidia_cdi_hook() {
  local release cache archive staged
  archive="nvidia-container-toolkit_${NVIDIA_TOOLKIT_VERSION#v}_deb_amd64.tar.gz"
  release="https://github.com/NVIDIA/nvidia-container-toolkit/releases/download/$NVIDIA_TOOLKIT_VERSION"
  cache="$INSTALL_DIR/download/nvidia-toolkit/$NVIDIA_TOOLKIT_VERSION"
  install -d -m 0700 "$INSTALL_DIR/download/nvidia-toolkit" "$cache"
  printf '%s  %s\n' "$NVIDIA_TOOLKIT_SHA256" "$archive" | atomic_write "$cache/checksums.txt"
  verified_asset "$release/$archive" "$cache/$archive" 256 "$cache/checksums.txt"
  staged=$(mktemp -d "$cache/extract.XXXXXX")
  if ! extract_cdi_hook "$cache/$archive" "$staged"; then
    rm -rf -- "$staged"
    die 'the NVIDIA container toolkit release lacks an amd64 base package with nvidia-cdi-hook'
  fi
  atomic_binary "$staged/usr/bin/nvidia-cdi-hook" "$INSTALL_DIR/bin/nvidia-cdi-hook"
  rm -rf -- "$staged"
  # Nothing runs from an older release's archive once the hook is replaced.
  find "$INSTALL_DIR/download/nvidia-toolkit" -mindepth 1 -maxdepth 1 ! -name "$NVIDIA_TOOLKIT_VERSION" -exec rm -rf -- {} +
}

# update_gpu_runtime refreshes a GPU host's hook and handler settings during a
# host update. A failed download keeps the installed hook, so GitHub being
# unreachable does not hold up the gVisor and Flux updates.
update_gpu_runtime() {
  local status
  gpu_enabled && gpu_handlers_present || return 0
  run_checked status install_hook_or_warn
  (( status == 0 )) || log 'warning: kept the installed nvidia-cdi-hook; the next host update tries again'
  render_gpu_runtime
}

install_hook_or_warn() {
  die() { log "warning: $*"; exit 1; }
  install_nvidia_cdi_hook
}

# extract_cdi_hook extracts usr/bin/nvidia-cdi-hook from the release archive's
# base package into a directory. Errors return, so the caller cleans up.
extract_cdi_hook() {
  local -a packages
  tar -xzf "$1" -C "$2" --no-same-owner --wildcards '*/nvidia-container-toolkit-base_*_amd64.deb' || return 1
  mapfile -t packages < <(find "$2" -type f -name 'nvidia-container-toolkit-base_*_amd64.deb')
  (( ${#packages[@]} == 1 )) || return 1
  dpkg-deb --fsys-tarfile "${packages[0]}" | tar -x -C "$2" --no-same-owner ./usr/bin/nvidia-cdi-hook || return 1
  [[ -f $2/usr/bin/nvidia-cdi-hook && ! -L $2/usr/bin/nvidia-cdi-hook ]]
}

# The GPU smoke test ------------------------------------------------------------
#
# Control Center delivers the device plugin and the GPU runtime classes only to
# hosts that record the gpu host feature, so the test follows
# record_host_features. Runtime reports the feature within a minute, and
# Control Center delivers on its next pass. The names below are those of
# Control Center's GPU workloads (api/internal/controlplane/machineconfig/gpu).

GPU_DELIVERY_WAIT=600
# A host update finds the device plugin running, but a K3s upgrade just before
# it makes the plugin register its GPUs again.
GPU_UPDATE_WAIT=120
# The exit status of a failed test whose host update may have been superseded.
GPU_UNCONFIRMED=75
# Longer than list_host_gpus lets nvidia-smi run.
GPU_LIST_WAIT=40
GPU_CLASSES=(gvisor-gpu gvisor-gpu-video)

# gpu_smoke_test is bootstrap's GPU smoke test. It first waits for Control
# Center to deliver the device plugin.
gpu_smoke_test() {
  local deadline next grace=0 pods
  gpu_enabled || return 0
  # A smoke Pod left by an interrupted run would hold a GPU, also on runs that
  # do not test, which keep the last outcome.
  if ! gpu_offered; then
    kube -n livepeer delete pod/livepeer-gpu-smoke --ignore-not-found --wait=false >/dev/null ||
      log 'warning: cannot delete the previous GPU smoke test Pod, which may hold a GPU'
    return 0
  fi
  # Kubernetes API errors skip the test: the host is set up, and the test can
  # run later.
  if ! kube -n livepeer delete pod/livepeer-gpu-smoke --ignore-not-found --wait=true --timeout=120s >/dev/null; then
    gpu_smoke_skipped 'cannot delete the previous GPU smoke test Pod'
    return 0
  fi
  record_gpu_model
  log "Waiting up to $((GPU_DELIVERY_WAIT / 60)) minutes for Control Center to deliver the GPU device plugin."
  deadline=$((SECONDS + GPU_DELIVERY_WAIT)) next=$((SECONDS + 60))
  until gpu_delivered; do
    if (( SECONDS >= next && SECONDS < deadline )); then
      log "Still waiting for the GPU device plugin; up to $(((deadline - SECONDS + 59) / 60)) min left."
      next=$((SECONDS + 60))
    fi
    if (( SECONDS >= deadline )); then
      if ! kube -n livepeer-gpu get daemonset/livepeer-gpu-device-plugin >/dev/null 2>&1; then
        gpu_smoke_skipped 'Control Center has not delivered the GPU device plugin'
      elif ! kube get runtimeclass "${GPU_CLASSES[@]}" >/dev/null 2>&1; then
        gpu_smoke_skipped 'the GPU runtime classes are missing'
      elif ! pods=$(kube -n livepeer-gpu get pods -l app=livepeer-gpu-device-plugin -o json); then
        gpu_smoke_skipped 'cannot read the GPU device plugin Pod'
      elif [[ $(jq '.items | length' <<< "$pods") == 0 ]]; then
        gpu_smoke_skipped 'the GPU device plugin has no Pod on this node'
      elif gpu_plugin_starting <<< "$pods"; then
        # Such as while its image is pulled; that says nothing about the GPUs.
        gpu_smoke_skipped 'the GPU device plugin has not started; see its Pod in the livepeer-gpu namespace'
      elif ! kube get nodes -o json >/dev/null; then
        gpu_smoke_skipped 'cannot read the node'
      elif (( ! grace )); then
        # A plugin that only just started may not have registered yet.
        grace=1 deadline=$((SECONDS + 60))
        continue
      else
        gpu_smoke_failed 'the GPU device plugin registered no GPUs; see its Pod in the livepeer-gpu namespace'
      fi
      return 0
    fi
    sleep 10
  done
  gpu_smoke_classes
}

# update_gpu_smoke_test repeats the GPU smoke test during a host update, which
# can replace gVisor. Apps have stopped by then, so the GPUs are free. A failed
# test withdraws the GPUs and lets the update finish. Only if the update cannot
# confirm then that it is still current does it stop, so that its Job runs again.
update_gpu_smoke_test() {
  local status GPU_HOST_UPDATE=1
  gpu_enabled && gpu_handlers_present && gpu_feature_recorded || return 0
  record_gpu_model
  run_checked status repeat_gpu_smoke_test
  (( status != GPU_UNCONFIRMED )) ||
    die 'the GPU smoke test failed, but this host upgrade could not confirm that it is still current'
  (( status == 0 )) || log "warning: the GPU smoke test stopped before it could record its outcome"
}

# repeat_gpu_smoke_test fails only a GPU that Kubernetes offers and an app
# cannot use. Control Center itself notices missing GPUs and unsupported
# drivers, and offers the GPUs again once the operator fixes them, while a
# failed test keeps them off until a run with --gpu.
repeat_gpu_smoke_test() {
  local driver deadline=$((SECONDS + GPU_UPDATE_WAIT))
  if driver=$(nvidia_module_version) && ! gvisor_supports_driver "$driver"; then
    gpu_smoke_skipped "gVisor $GVISOR_VERSION does not support NVIDIA driver $driver"
    return 0
  fi
  until gpu_delivered; do
    if (( SECONDS >= deadline )); then
      gpu_smoke_skipped 'Kubernetes has no GPU to allocate'
      return 0
    fi
    sleep 5
  done
  gpu_smoke_classes
}

# record_gpu_model saves the GPU model as an annotation on the node: the name
# NVML reports, unchanged, and the memory of one GPU in MiB. App Reconciler
# reads it (gpu_model.go), and GPU apps advertise it in discovery, which is
# public, so it holds no UUID. The host's nvidia-smi sees all GPUs that apps can
# get, also while apps use them. GPUs with different names get no annotation,
# and those with one name but different or no own memory get only the name.
# Only discovery depends on it, so a failure just warns.
record_gpu_model() {
  local listed model annotation=livepeer.io/gpu-model-
  # On a broken GPU nvidia-smi can hang in the driver, where not even SIGKILL
  # ends it. read then stops waiting, and what still waits for nvidia-smi holds
  # neither the installation lock (9) nor this run's output.
  if ! IFS= read -r -d '' -t "$GPU_LIST_WAIT" listed < <(exec 2>/dev/null 9>&-; list_host_gpus) ||
    ! model=$(jq -Rsc '
      [split("\n")[] | capture("^(?<name>.+), (?<memory>[0-9]+|\\[[^,]*\\])$")] |
      if length == 0 then error("no GPU") else . end |
      (map(.memory) | unique) as $memory |
      if map(.name) | unique | length > 1 then empty
      else {name: .[0].name} + (if ($memory | length) == 1 and ($memory[0] | test("^[1-9]"))
        then {memory_mib: ($memory[0] | tonumber)} else {} end) end' <<< "$listed" 2>/dev/null); then
    log 'warning: nvidia-smi, run through systemd-run and D-Bus, did not name the GPUs, so discovery may not name them or may name earlier ones'
    return 0
  fi
  if [[ -n $model ]]; then
    annotation="livepeer.io/gpu-model=$model"
  else
    log "warning: this host's GPUs are of different models, so discovery does not name them"
  fi
  kube annotate nodes --all --overwrite "$annotation" >/dev/null ||
    log 'warning: could not record the GPU model, so discovery may not name it'
}

# list_host_gpus prints the name and memory of each GPU, and a NUL once the
# list is complete. The host's systemd runs nvidia-smi: in the host update's
# Job, one that hangs could keep the Job from ending. nvidia-smi exits with 14
# when a GPU that it lists has a corrupted infoROM, which does not keep apps
# from using it.
list_host_gpus() {
  local listed status=0
  listed=$(systemd-run --quiet --wait --collect --pipe -p RuntimeMaxSec=30 -p TimeoutStopSec=5 -- \
    nvidia-smi --query-gpu=name,memory.total --format=csv,noheader,nounits </dev/null) || status=$?
  (( status == 0 || status == 14 )) || return "$status"
  printf '%s\0' "$listed"
}

# gpu_smoke_classes runs nvidia-smi on one GPU under each GPU runtime class and
# records the outcome in logs/gpu-smoke.log.
gpu_smoke_classes() {
  local free image class output status rejected failed failure report=''
  if ! free=$(free_gpus); then
    gpu_smoke_skipped 'cannot count the free GPUs'
    return 0
  fi
  if (( free < 1 )); then
    gpu_smoke_record skipped 'every GPU is in use'
    log 'Every GPU is in use, so the GPU smoke test did not run.'
    return 0
  fi
  if ! image=$(kube -n livepeer-gpu get daemonset/livepeer-gpu-device-plugin -o jsonpath='{.spec.template.spec.containers[0].image}'); then
    gpu_smoke_skipped "cannot read the GPU device plugin's image"
    return 0
  fi
  if [[ ! $image =~ ^[a-z0-9][A-Za-z0-9./:_-]*@sha256:[0-9a-f]{64}$ ]]; then
    gpu_smoke_failed "the GPU device plugin's image is not pinned by digest"
    return 0
  fi
  for class in "${GPU_CLASSES[@]}"; do
    rejected=0 failed=0 failure=''
    while true; do
      status=0
      output=$(gpu_smoke_pod "$class" "$image") || status=$?
      if (( status == 4 && rejected < 2 )); then
        # The kubelet can reject Pods, such as while the device plugin registers
        # again after K3s restarts.
        rejected=$((rejected + 1))
      elif (( status == 1 && ! failed )); then
        # A failure is tried once more, since it keeps the GPUs off until an
        # operator acts, also after an unattended update.
        failed=1 failure=$output
      else
        break
      fi
      sleep 10
    done
    # Only a pass outweighs a failure: a second Pod that cannot run says
    # nothing about the first.
    if (( failed && status != 0 )); then status=1 output=$failure; fi
    # A skip keeps the classes that passed before it.
    case $status in
      0) report+="$class: $output"$'\n'; continue ;;
      2) if [[ $output == *'Insufficient nvidia.com/gpu'* ]]; then
           gpu_smoke_record skipped 'every GPU is in use' "${report%$'\n'}"
           log 'Every GPU is in use, so the GPU smoke test did not run.'
         else
           gpu_smoke_skipped "the smoke test Pod could not be scheduled: ${output%%$'\n'*}" "${report%$'\n'}"
         fi ;;
      3) gpu_smoke_skipped "${output%%$'\n'*}" "${report%$'\n'}" ;;
      4) gpu_smoke_skipped "the kubelet did not run the smoke test Pod: ${output%%$'\n'*}" "${report%$'\n'}" ;;
      *) gpu_smoke_failed "nvidia-smi did not list a GPU under $class" "$output" ;;
    esac
    return 0
  done
  gpu_smoke_record passed '' "${report%$'\n'}"
  log "GPU smoke test passed: nvidia-smi listed a GPU under ${GPU_CLASSES[*]}."
}

# gpu_delivered reports whether both GPU runtime classes exist and the device
# plugin has registered GPUs.
gpu_delivered() {
  kube get runtimeclass "${GPU_CLASSES[@]}" >/dev/null 2>&1 || return 1
  kube get nodes -o json 2>/dev/null |
    jq -e '[.items[].status.allocatable["nvidia.com/gpu"] // "0" | tonumber] | add > 0' >/dev/null
}

# gpu_plugin_starting reports, from its Pods' JSON, whether the device plugin's
# container has not run yet because it is still being created or pulled.
gpu_plugin_starting() {
  jq -e '
    all(.items[].status.containerStatuses // [] | .[];
      .restartCount == 0 and .state.running == null and .state.terminated == null and
      (.state.waiting.reason // "ContainerCreating" |
        IN("ContainerCreating", "PodInitializing", "ErrImagePull", "ImagePullBackOff")))' >/dev/null
}

# free_gpus prints how many GPUs no Pod bound to the node holds until it ends.
# As for the scheduler, a Pod holds the larger of its containers' sum and its
# largest init container.
free_gpus() {
  { kube get nodes -o json && kube get pods -A -o json; } | jq -s '
    def gpus: [.[].resources.limits["nvidia.com/gpu"] // "0" | tonumber];
    ([.[0].items[].status.allocatable["nvidia.com/gpu"] // "0" | tonumber] | add // 0) -
    ([.[1].items[] | select(.spec.nodeName != null and .status.phase != "Succeeded" and .status.phase != "Failed") |
      [(.spec.containers | gpus | add // 0), (.spec.initContainers // [] | gpus | max // 0)] | max] | add // 0)'
}

# gpu_smoke_pod runs the smoke Pod under a runtime class and prints what
# nvidia-smi listed, or why it failed. After the reason, it returns 2 when the
# Pod could not be scheduled, 3 when the Kubernetes API failed, and 4 when the
# kubelet rejected or evicted the Pod.
gpu_smoke_pod() {
  local state='' current read=0 status=1 output deadline=$((SECONDS + 180))
  if ! kube -n livepeer delete pod/livepeer-gpu-smoke --ignore-not-found --wait=true --timeout=120s >/dev/null; then
    printf 'cannot delete the previous GPU smoke test Pod\n'
    return 3
  fi
  if ! sed -e "s|@RUNTIME_CLASS@|$1|" -e "s|@IMAGE@|$2|" "$SCRIPT_DIR/manifests/gpu-smoke.yaml" | kube apply -f - >/dev/null; then
    printf 'cannot create the GPU smoke test Pod\n'
    return 3
  fi
  while (( SECONDS < deadline )); do
    # read is whether the latest read worked, so an API outage is no timeout.
    if current=$(kube -n livepeer get pod/livepeer-gpu-smoke \
      -o jsonpath='{.status.phase} {.status.reason} {.status.conditions[?(@.type=="PodScheduled")].reason}'); then
      state=$current read=1
    else
      read=0
    fi
    case $state in
      Succeeded*) status=0; break ;;
      # The kubelet sets a Pod reason only when it rejects or evicts the Pod,
      # not when a container fails.
      'Failed '[A-Za-z]*) status=4; break ;;
      Failed*) break ;;
      *Unschedulable) status=2; break ;;
    esac
    sleep 2
  done
  if (( ! read )); then
    kube -n livepeer delete pod/livepeer-gpu-smoke --wait=false >/dev/null 2>&1 || true
    printf 'cannot read the GPU smoke test Pod\n'
    return 3
  fi
  if (( status == 2 )); then
    output=$(kube -n livepeer get pod/livepeer-gpu-smoke \
      -o jsonpath='{.status.conditions[?(@.type=="PodScheduled")].message}' 2>&1 | head -c 1024) || true
  elif (( status == 4 )); then
    output=$(kube -n livepeer get pod/livepeer-gpu-smoke -o jsonpath='{.status.reason}: {.status.message}' 2>&1 | head -c 1024) || true
  elif ! output=$(kube -n livepeer logs livepeer-gpu-smoke --limit-bytes=4096 2>&1) && (( status == 0 )); then
    # Only a Pod that succeeded needs its log for the outcome, so a failed read
    # is the API's. A Pod that failed, or did not finish in time, has failed
    # whatever its log says: the read only adds detail, and so does kubectl's
    # error, such as for a container that never started.
    kube -n livepeer delete pod/livepeer-gpu-smoke --wait=false >/dev/null 2>&1 || true
    printf "cannot read the GPU smoke test Pod's log\n"
    return 3
  fi
  if (( status == 1 )); then
    printf 'Pod %s after %s s\n' "${state:-unknown}" "$((SECONDS + 180 - deadline))"
    kube -n livepeer get events --field-selector involvedObject.name=livepeer-gpu-smoke \
      -o jsonpath='{range .items[*]}{.reason}: {.message}{"\n"}{end}' 2>/dev/null | tail -n 5 || true
  fi
  kube -n livepeer delete pod/livepeer-gpu-smoke --wait=false >/dev/null 2>&1 || true
  printf '%s\n' "$output"
  (( status == 0 )) || return "$status"
  grep -Eq '^GPU [0-9]+: ' <<< "$output"
}

# gpu_smoke_record writes the outcome with its time and reason, then details,
# and reports it with the GPU support; a failure withdraws GPU support next.
gpu_smoke_record() {
  {
    printf '%s %s%s\n' "$1" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "${2:+: $2}"
    if [[ -n ${3:-} ]]; then printf '%s\n' "$3"; fi
  } | atomic_write "$INSTALL_DIR/logs/gpu-smoke.log"
  [[ $1 == failed ]] || record_gpu_support offered
}

# gpu_smoke_skipped records a smoke test that could not run, with a warning,
# and any classes that passed first. The host keeps offering GPUs.
gpu_smoke_skipped() {
  gpu_smoke_record skipped "$1" "${2:-}"
  log "warning: the GPU smoke test did not run: $1; rerun bootstrap later to run it"
}

# gpu_smoke_failed withdraws the gpu host feature, so Control Center removes
# the GPU workloads, and CPU apps keep running. A run that checks GPUs strictly
# stops; others warn. A host update that may have been superseded during the
# test records nothing and stops (update_gpu_smoke_test): the update that
# replaces it could not offer the GPUs again.
gpu_smoke_failed() {
  if (( ${GPU_HOST_UPDATE:-0} )) && ! (require_current_host_plan); then exit "$GPU_UNCONFIRMED"; fi
  gpu_smoke_record failed "$1" "${2:-}"
  withdraw_gpu_feature smoke_failed
  (( ! GPU_STRICT )) ||
    die "the GPU smoke test failed: $1; see $INSTALL_DIR/logs/gpu-smoke.log, fix the cause, then rerun with --gpu"
  log "warning: the GPU smoke test failed: $1; see $INSTALL_DIR/logs/gpu-smoke.log"
  log 'warning: this host no longer offers GPUs; fix the cause, then rerun with --gpu'
}
