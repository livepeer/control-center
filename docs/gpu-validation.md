# NVIDIA GPUs in gVisor app Pods

This records the #207 validation: NVIDIA GPU access from app Pods under gVisor
`nvproxy`, using the K3s, containerd and gVisor releases Runtime ships. It ends
with recommendations on the decisions listed in #206. The files in
[`gpu-validation/`](gpu-validation/) reproduce it.

## Summary

- **It works within the app policy.** A Pod that keeps every creation rule of
  `livepeer-app-pods` ran CUDA, NVENC and NVDEC on an L4. It ran as a non-root
  user with a read-only root filesystem, no capabilities and Pod Security
  `restricted`. The policy did not admit `gvisor-gpu` then, so the test copy
  did, and it dropped the update rule, so test Pods can be removed. The policy
  now admits GPU apps itself (#211), and the test copy drops that rule for the
  tests that break it on purpose.
- **Use a separate runtime class.** A Pod on a runtime handler with `nvproxy`
  fails to start when the host driver is not on gVisor's list, even if it uses
  no GPU. Keep `nvproxy` off the shared `gvisor` class.
- **Set `NVIDIA_VISIBLE_DEVICES=void` on GPU containers.** NVIDIA's CUDA base
  images set `NVIDIA_VISIBLE_DEVICES=all`. With a GPU allocated, that makes
  runsc take its legacy `nvidia-container-cli` path instead of the CDI devices:
  the container fails to start, or, when `nvidia-container-cli` is installed,
  runsc asks it for every GPU on the machine.
- **Driver capabilities are set per runtime handler, not per app.** With CDI,
  runsc ignores the container's `NVIDIA_DRIVER_CAPABILITIES` and allows what the
  handler's `nvproxy-allowed-driver-capabilities` allows.
- **GPU memory did not carry over between Pods.** One Pod filled 21.3 GiB of
  the 22.0 GiB that CUDA reports on the L4 with a pattern and exited without
  freeing it. The next Pod's 21.3 GiB allocation, which must overlap it by at
  least 20.6 GiB, was all zeros.

- **An app can use a GPU only through that GPU's device file.** gVisor does not
  check which GPU an app asks the driver for, but the driver refuses every GPU
  whose device file the app's sandbox does not hold open. This was tested on a
  machine with one GPU; two apps on two GPUs are #241.

## Recommendations for #206

| Decision | Recommendation |
| --- | --- |
| Own runtime class | Yes. Add `gvisor-gpu`, using the same runsc binary and gVisor network as `gvisor` with `nvproxy` on. Extend `livepeer-app-pods` to admit `gvisor-gpu` only for Pods that request `nvidia.com/gpu`, and to require `NVIDIA_VISIBLE_DEVICES=void` on them. A GPU request on the `gvisor` class only fails (`CUDA_ERROR_NO_DEVICE`). |
| Driver capabilities | `compute,utility` by default. Because capabilities are per handler, offer `video` (NVENC/NVDEC) through a second class, such as `gvisor-gpu-video`, that the app definition selects. Do not allow `graphics`. |
| Operator opt-in | Yes, per machine. GPU support adds the toolkit, a privileged device plugin and CDI hooks to the host. It also ties host driver updates to gVisor's driver list (#210). |
| Minimum driver and exposure | A driver on the list for the pinned gVisor release (`runtime/gvisor/nvidia-drivers.json`), from NVIDIA's open kernel modules, held at its version. The sandbox reaches `/dev/nvidiactl`, `/dev/nvidia-uvm` and the allocated `/dev/nvidiaN`, only through nvproxy's per-driver ioctl allowlist. gVisor still protects the host from the app, but a flaw in a passed-through driver feature is reachable, so driver updates belong to the security plan. |

## Test machine

| Item | Value |
| --- | --- |
| Machine | GCP `controlcenter-staging-gpu-gcp`, 4 vCPU, 15 GiB, enrolled in staging Control Center |
| GPU | NVIDIA L4 (AD104GL), one GPU: 23034 MiB in `nvidia-smi`, 22.0 GiB total in CUDA |
| OS and kernel | Ubuntu 24.04.5, 7.0.0-1021-gcp |
| Driver | 580.196.07, Ubuntu's signed open kernel modules (`linux-modules-nvidia-580-server-open-gcp`) |
| Runtime | Control Center 48f1989: K3s v1.37.4+k3s1, gVisor release-20261207.2 (systrap) |
| Toolkit | `nvidia-container-toolkit-base` 1.20.3-1 (commit 1f7f78de) |
| Device plugin | NVIDIA k8s-device-plugin v0.20.2, `sha256:7673383d…d463` |

## Setup

1. **Host packages.** Add NVIDIA's container toolkit repository (key fingerprint
   `C95B 321B 61E8 8C18 09C4 F759 DDCA E044 F796 ECB0`), then install and hold
   the toolkit base and the driver's video libraries:

   ```sh
   apt-get install nvidia-container-toolkit-base=1.20.3-1 \
     libnvidia-encode-580-server=580.196.07-0ubuntu0.24.04.1 \
     libnvidia-decode-580-server=580.196.07-0ubuntu0.24.04.1
   apt-mark hold nvidia-container-toolkit-base \
     libnvidia-encode-580-server libnvidia-decode-580-server
   ```

   Only the base package is needed: CDI specs call its
   `/usr/bin/nvidia-cdi-hook`. Do not install `libnvidia-container-tools`; see
   [the legacy path](#legacy-path).
   The base package also installs `nvidia-container-runtime`, so K3s adds an
   `nvidia` containerd handler. The app policy already rejects that class.
2. **Kernel and sysctl.** The driver packages loaded `nvidia`, `nvidia_uvm`,
   `nvidia_modeset` and `nvidia_drm` at boot and created `/dev/nvidia0`,
   `/dev/nvidiactl` and `/dev/nvidia-uvm`. `vm.max_map_count` was already
   1048576, Ubuntu's default, which meets gVisor's advice of at least 1000000.
3. **runsc handler.** Write `/opt/livepeer/config/runsc-gpu.toml`:

   ```toml
   binary_name = "/opt/livepeer/bin/runsc"
   [runsc_config]
     platform = "systrap"
     nvproxy = "true"
     nvproxy-allowed-driver-capabilities = "compute,utility,video"
   ```

   Append this to
   `/opt/livepeer/k3s/agent/etc/containerd/config-v3.toml.tmpl`, then run
   `systemctl restart livepeer-k3s`:

   ```toml
   [plugins.'io.containerd.cri.v1.runtime'.containerd.runtimes.runsc-gpu]
     runtime_type = "io.containerd.runsc.v1"
     cni_conf_dir = "/opt/livepeer/config/gvisor-cni"
   [plugins.'io.containerd.cri.v1.runtime'.containerd.runtimes.runsc-gpu.options]
     TypeUrl = "io.containerd.runsc.v1.options"
     ConfigPath = "/opt/livepeer/config/runsc-gpu.toml"
   ```

   `/opt/livepeer` is the default installation directory; Runtime's own files
   use `@INSTALL_DIR@`. The bootstrap writes the containerd template and
   `runsc.toml` when it runs (`write_host_configuration`), so rerunning it on
   the machine removes this handler. Control Center's host-components updates
   (`upgrade_host_components`) leave both files alone but replace
   `/opt/livepeer/bin/runsc`, which the GPU handler shares, so a gVisor update
   also changes which drivers GPU Pods accept (#210). The bootstrap's `--gpu`
   option now writes the GPU handlers; see
   [GPU support](../runtime/README.md#gpu-support).
4. **Runtime class and device plugin.** Create a `gvisor-gpu` RuntimeClass with
   handler `runsc-gpu`, label the node `nvidia.com/gpu.present=true` and apply
   [`device-plugin.yaml`](gpu-validation/device-plugin.yaml), which uses the
   toolkit package's `/usr/bin/nvidia-cdi-hook`; the bootstrap's `--gpu`
   installs the hook as `/opt/livepeer/bin/nvidia-cdi-hook` instead, and
   Control Center now delivers both GPU runtime classes to every host, and the
   plugin to hosts with GPU support on (see the GPU section of the Runtime
   README). Its manifest also drops the chart's service account and RBAC and denies all
   network traffic; the plugin uses neither, and registered the L4 with them
   removed. Delete this validation plugin (its namespace, ClusterRole and
   ClusterRoleBinding) before Control Center delivers its own, since both
   register `nvidia.com/gpu` and write the same CDI spec. In
   `cdi-cri` mode the plugin writes
   `/var/run/cdi/k8s.device-plugin.nvidia.com-gpu.json` and names devices by GPU
   UUID. containerd 2 reads `/var/run/cdi` by default.
5. **Test namespace.** Pipe the live `livepeer-app-pods` policy through
   [`test-pods.py namespace`](gpu-validation/test-pods.py) and apply it. Run
   tests with `test-pods.py pods <test>…`, then read each Pod's log. Test Pods
   keep the app finalizer; the script's help shows how to remove it before
   deleting them.

The device plugin's own runtime is runc with `privileged: true` and the host
root mounted read-only at `/driver-root`: NVML needs the device nodes and driver
libraries. The manifest drops the chart's MPS daemon, environment and mounts,
because Runtime does not share GPUs. Its socket directory stays
`/var/lib/kubelet/device-plugins` although Runtime sets the kubelet `root-dir`
to `/opt/livepeer/kubelet`; the pod-resources socket moves there. The
toolkit's `nvidia-cdi-refresh` unit also writes `/var/run/cdi/nvidia.yaml`; the
plugin does not use it.

## Checks

| Check | Test | Result |
| --- | --- | --- |
| CUDA in a GPU Pod | `probe`, `vectoradd-void` | One device, `NVIDIA L4`, with the host's UUID. `vectorAdd` passed and `nvidia-smi -L` listed the GPU. |
| NVENC/NVDEC with a read-only root | `transcode` | 10 s of 1080p30 encoded with `h264_nvenc`, then decoded with NVDEC and encoded with `hevc_nvenc`: 300 frames. |
| NVENC sessions | `nvenc-sessions` | 12 encodes of 20 s of 720p30, each read in real time, all succeeded. The last started 22.5 s before the first ended, and `nvidia-smi` on the host counted 12 encoder sessions during the run. NVIDIA does not cap sessions on datacenter GPUs such as the L4. |
| No GPU without a limit | `no-limit-gpu-class`, `no-limit-gvisor` | With `NVIDIA_VISIBLE_DEVICES=all` and no `nvidia.com/gpu` limit, on either class: no device nodes and no `libcuda`. |
| CDI annotation | `cdi-annotation` | A Pod annotation `cdi.k8s.io/…: nvidia.com/gpu=all` injected nothing. |
| GPU request on `gvisor` | `gpu-on-gvisor` | Device nodes appear but opening them fails with ENXIO and `cuInit` returns `CUDA_ERROR_NO_DEVICE`. runsc's source decides from the Pod sandbox's spec, which has no GPU, so nvproxy comes only from the handler's config. |
| CPU Pod on `gvisor-gpu` | `cpu-on-gpu-class` | Runs normally while the driver is supported. |
| GPU memory between Pods | `memory-write`, then `memory-read` | Each allocated 21.3 GiB of 21.8 GiB free. The second Pod's allocation had no `0xA5` bytes and no nonzero bytes. |
| Device nodes | `probe` | `/dev/nvidiactl`, `/dev/nvidia-uvm` and `/dev/nvidia0` open. `/dev/nvidia-modeset` and `/dev/nvidia-uvm-tools` exist but fail with ENXIO. |
| Unsupported driver | runsc release-20261005.0, which lacks 580.196.07, as handler binary | Every Pod on a handler with nvproxy, including a CPU-only Pod, stays Pending. The Pod event shows only `cannot read client sync file: waiting for sandbox to start: EOF`; runsc's debug log shows `registering nvproxy driver: unsupported Nvidia driver version: 580.196.07`. The same binary without nvproxy ran a CPU Pod. |
| Driver capabilities | `nvenc-without-video`, `graphics-request` | NVENC worked although the container asked for `compute,utility` only, and asking for the disallowed `graphics` did not fail. With CDI, runsc uses only `nvproxy-allowed-driver-capabilities` (`runsc/boot/loader.go`, `vfs.go`); it reads the environment only on the legacy path (`runsc/container/container.go`). |
| Real policy | server dry run in `livepeer-apps` | `livepeer-app-pods` rejected `gvisor-gpu`: "App Pods require the isolated runtime and unprivileged identity." It now admits it for GPU apps (#211). |

These ran on the setup above, where `gvisor-gpu` allowed `video`. On the classes
that Control Center delivers (03e26c4, gVisor release-20261207.4),
`memory-write`, `memory-read`, `transcode` and `nvenc-without-video` gave the
same results, the last two on `gvisor-gpu-video`.

### Legacy path

`vectoradd`, NVIDIA's CUDA sample without the override, failed to start:
`setting up nvproxy for gofer: failed to locate nvidia-container-cli in PATH`.
The CDI spec appends `NVIDIA_VISIBLE_DEVICES=void`, but runsc treats a final
`void` after another value as Docker's marker and uses the earlier value, here
the image's `all` (`runsc/specutils/nvidia.go`). It then configures the
container through `nvidia-container-cli`. With `libnvidia-container-tools`
installed for one run, runsc called
`nvidia-container-cli configure --device=all --compute --utility`. The
allocated GPU was the only one on this machine. On a machine with more GPUs,
`--device=all` names every GPU, not the one the device plugin allocated.
Setting `NVIDIA_VISIBLE_DEVICES=void` in the Pod spec replaces the image's
value, and the sample then passed through CDI.

### Host files in the sandbox

The device plugin's CDI spec for the GPU adds:

- device nodes `/dev/nvidia0`, `/dev/nvidiactl`, `/dev/nvidia-uvm`,
  `/dev/nvidia-uvm-tools`, `/dev/nvidia-modeset`, `/dev/dri/card0` and
  `/dev/dri/renderD128`. gVisor serves only `nvidiactl`, `nvidia-uvm` and
  `nvidiaN`;
- a writable bind of the `nvidia-persistenced` socket
  (`/run/nvidia-persistenced/socket`);
- read-only mounts of `nvidia-smi`,
  `nvidia-debugdump`, `nvidia-persistenced`, `nvidia-cuda-mps-control`,
  `nvidia-cuda-mps-server`, `nvidia-xconfig`, `/etc/OpenCL/vendors/nvidia.icd`,
  the driver's GSP firmware and its libraries `libcuda`, `libcudadebugger`,
  `libnvcuvid`, `libnvidia-cfg`, `libnvidia-encode`, `libnvidia-ml`,
  `libnvidia-nscq`, `libnvidia-nvvm`, `libnvidia-opencl`,
  `libnvidia-opticalflow`, `libnvidia-pkcs11`, `libnvidia-ptxjitcompiler` and
  `libvdpau_nvidia`, and `/dev/null` at
  `/var/run/nvidia-container-devices/void`;
- `NVIDIA_VISIBLE_DEVICES=void`, `NVIDIA_CTK_LIBCUDA_DIR`, and five
  `nvidia-cdi-hook` createContainer hooks: `create-symlinks`,
  `disable-device-node-modification`, `enable-cuda-compat`,
  `update-application-profile` and `update-ldcache`.

### Reaching another GPU

NVIDIA's driver lets a process use a GPU only while the process holds that
GPU's device file open (`nv_is_gpu_accessible` in `kernel-open/nvidia/nv.c`).
Under gVisor that process is the sandbox: nvproxy passes on the requests that
list the machine's GPUs, attach one and allocate a device on it, and does not
check which GPU they name. So the isolation between two apps rests on the
driver's rule, and on a sandbox getting only its own GPU's file.

[`gpureach.py`](gpu-validation/gpureach.py) tests the rule. It makes these
requests itself, for every GPU that the driver lists, since CUDA and
`nvidia-smi` stop at the GPUs they were given. Results on the L4 with driver
580.196.07 and gVisor release-20261207.4:

| Run | Result |
| --- | --- |
| `blind`, in Pods under `gvisor-gpu` and `gvisor-gpu-video` | GPU 0 usable with its device file open, so nvproxy passes these requests to the driver, and refused once that is closed: `NV_ERR_INSUFFICIENT_PERMISSIONS` (0x1b) |
| `blind`, as an ordinary user on the host | The same, so the refusal is the driver's |

`blind` closes the only GPU's file to stand in for another app's GPU, whose file
the sandbox never gets. It does not show that two apps on one machine each get
only their own GPU's file; that needs a second GPU (#241).

The driver's list itself is not limited to the app's GPUs (`nvidia_read_card_info`
in the same file), so an app can learn how many GPUs a machine has and their PCI
addresses.

### Which GPU a Pod holds

The kubelet records it: `kubelet_internal_checkpoint` in the device-plugin
directory maps each Pod UID and container to GPU UUIDs, and the pod-resources
API (`/opt/livepeer/kubelet/pod-resources/kubelet.sock`) serves the same data.
Runtime's components mount neither today, so reading either is new host access.
Without it:

- a machine with one GPU, or several identical GPUs that #206 treats as one
  model, needs no mapping for assignment or discovery;
- Kubernetes Dynamic Resource Allocation records allocated devices in
  ResourceClaim status, which the app reconciler can read through the API. It
  needs NVIDIA's DRA driver instead of the device plugin, which this validation
  did not try.

## Not covered

- **Consumer GPU: untested.** #207 asked for one, but only the L4 was available,
  so whether GeForce cards work under gVisor is not known. gVisor tests T4,
  A100, A10G, L4 and H100; it expects other GPUs of those generations to work.
  NVIDIA limits GeForce cards to
  [12 NVENC sessions per system](https://docs.nvidia.com/video-technologies/video-codec-sdk/13.1/nvenc-application-note/index.html),
  over all of a machine's cards, so apps on different cards share them.
- **More than one GPU: untested.** No machine with two GPUs was available. The
  rule that separates them is [tested on one](#reaching-another-gpu); #241 tests
  the rest.
- **Upstream report.** runsc's `void` handling under Kubernetes CDI could be
  reported to gVisor.

These tests are ready for such machines. Start Pods named together at once,
except where it says so:

| Machine | Tests | Expected |
| --- | --- | --- |
| Two GPUs | `hold`; once it logs `holding the GPU`, `reach`. The same with a new `hold` and `reach-video` | The two print different `/dev/nvidiaN` files; with the same one, they share a GPU and the test has failed, even if `reach` says `ok`. `reach` uses its own GPU and is refused the other. It finishes while `hold` still runs, which then finds its GPU memory unchanged |
| Two GPUs | `memory-write probe`, then `memory-read memory-read` | Different UUIDs in each pair, so one of the last two reads the GPU that was written; no `0xA5` or nonzero byte in the last two |
| Two GPUs | `two-gpus` | A CUDA context on both GPUs |
| GeForce | `probe`, `vectoradd-void`, `memory-write`, `memory-read`, `transcode`, `nvenc-sessions`, one at a time | As on the L4 |
