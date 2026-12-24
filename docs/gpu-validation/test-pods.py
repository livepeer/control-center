#!/usr/bin/env python3
"""Generate the #207 GPU validation objects as Kubernetes JSON.

  kubectl get validatingadmissionpolicy livepeer-app-pods -o json \\
    | python3 test-pods.py namespace | kubectl apply -f -
  python3 test-pods.py pods probe vectoradd-void | kubectl apply -f -

`namespace` copies Runtime's livepeer-app-pods policy to a gpu207 namespace that
also enforces Pod Security restricted. The copy differs in two ways: it drops
the GPU rule, since some tests break it on purpose, and the update rule, so an
administrator can remove test Pods' finalizers. Test Pods meet every other rule:
an lp-app incarnation name and label, the finalizer, restartPolicy Never, the
livepeer-app service account without a token, one container that runs as a
non-root user with a read-only root filesystem and no capabilities, and only
emptyDir volumes.

Run `pods` without names to list the tests. Test Pods keep their finalizer,
so remove it before deleting them or the namespace:

  kubectl -n gpu207 get pods -o name | xargs -r -I{} kubectl -n gpu207 patch {} \
    --type=json -p='[{"op":"remove","path":"/metadata/finalizers"}]'
"""
import json
import pathlib
import secrets
import sys

HERE = pathlib.Path(__file__).resolve().parent
PROBE = (HERE / "cudaprobe.py").read_text()
REACH = (HERE / "gpureach.py").read_text()
# The images the validation ran, pinned to the digests their tags had then.
PYTHON = "python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14"
CUDA_SAMPLE = ("nvcr.io/nvidia/k8s/cuda-sample:vectoradd-cuda12.5.0"
               "@sha256:7c7540bdf1f942d4fb6db97069fd6c289471b54ac29e3c7fcdf914cf77af7d41")
# NVENC API 13.0; ffmpeg 9.x needs driver 610 or later.
FFMPEG = "linuxserver/ffmpeg:8.0.1-cli-ls67@sha256:c72eaf699cb104e84c5292ee9b2a65bf3110738dec113d7cfcef02d7bc21b056"
VOID = {"NVIDIA_VISIBLE_DEVICES": "void"}
VIDEO = {"NVIDIA_VISIBLE_DEVICES": "void", "NVIDIA_DRIVER_CAPABILITIES": "compute,utility,video"}

TRANSCODE = r"""set -e
cd /tmp
ffmpeg -hide_banner -loglevel error -f lavfi -i testsrc2=size=1920x1080:rate=30 -t 10 -c:v h264_nvenc -preset p4 nvenc.mp4
echo "NVENC h264 encode ok: $(stat -c %s nvenc.mp4) bytes"
ffmpeg -hide_banner -loglevel error -hwaccel cuda -hwaccel_output_format cuda -i nvenc.mp4 -c:v hevc_nvenc -preset p4 transcode.mp4
echo "NVDEC h264 -> NVENC hevc transcode ok: $(stat -c %s transcode.mp4) bytes"
ffprobe -v error -show_entries stream=codec_name,width,height,nb_frames -of compact transcode.mp4
"""
# Each encode reads its 20 s input in real time (-re), so the sessions overlap;
# the test also checks that the last one started well before the first ended. A
# refused one leaves no times behind.
SESSIONS = r"""cd /tmp
n=@SESSIONS@; pids=""; i=0; expected=$n
if ! gpu=$(nvidia-smi -L) || [ -z "$gpu" ]; then echo "INCONCLUSIVE: nvidia-smi does not name the GPU"; exit 2; fi
case "$gpu" in *GeForce*) [ $n -le 12 ] || expected=12 ;; esac
while [ $i -lt $n ]; do
  (date +%s.%N > start.$i
   ffmpeg -hide_banner -loglevel error -re -f lavfi -i testsrc2=size=1280x720:rate=30 -t 20 -c:v h264_nvenc -f null - 2>err.$i
   status=$?; if [ $status -eq 0 ]; then date +%s.%N > end.$i; else mv start.$i failed.$i; fi; exit $status) & pids="$pids $!"
  i=$((i+1))
done
ok=0; for p in $pids; do wait $p && ok=$((ok+1)); done
overlap=$(awk 'FILENAME ~ /start/ {if ($1 > s) s = $1} FILENAME ~ /end/ {if (e == "" || $1 < e) e = $1} END {printf "%.1f", e - s}' start.* end.*)
echo "NVENC sessions succeeded: $ok of $n; the last started ${overlap} s before the first ended"
cat err.* | sort | uniq -c | head -5
echo "expected $expected"
other=$(for i in start.*; do [ -e "end.${i#start.}" ] || echo "$i"; done; for i in failed.*; do
  [ -e "$i" ] && ! grep -q "OpenEncodeSessionEx failed" "err.${i#failed.}" && echo "$i"; done)
if [ -n "$other" ]; then echo "INCONCLUSIVE: encodes failed for another reason than a refused session"; exit 2; fi
[ "$ok" -eq $expected ] && awk -v o="$overlap" 'BEGIN {exit !(o > 10)}'
"""
SHORT_ENCODE = "cd /tmp && ffmpeg -hide_banner -loglevel error -f lavfi -i testsrc2=size=1280x720:rate=30 -t 2 -c:v h264_nvenc out.mp4 && echo encode ok"

# The GPU and ffmpeg must work in the same Pod, and NVENC on the video class (see
# transcode), or a failed encode says nothing about the runtime class. Nor does it
# on a GeForce card, whose session limit other apps can have used up.
NO_NVENC = r"""cd /tmp
encode() { ffmpeg -hide_banner -loglevel error "$@"; }
input="-f lavfi -i testsrc2=size=1280x720:rate=30 -t 2"
if ! gpu=$(nvidia-smi -L) || [ "${gpu#*GeForce}" != "$gpu" ] || ! encode -init_hw_device cuda $input -c:v mpeg4 cpu.mp4; then
  echo "INCONCLUSIVE: this needs a working GPU other than a GeForce, and ffmpeg"; exit 2
fi
if encode $input -c:v h264_nvenc nvenc.mp4 2>err; then echo "FAILED: NVENC works"; exit 1; fi
cat err
echo "ok if transcode passed on this machine: CUDA works and NVENC does not"
"""


def probe(mode="probe"):
    return ["python3", "-c", PROBE, mode]


def sessions(count):
    return ["sh", "-c", SESSIONS.replace("@SESSIONS@", str(count))]


# name: (image, command, runtime class, GPUs, env, annotations)
TESTS = {
    "probe": (PYTHON, probe(), "gvisor-gpu", 1, None, None),
    "vectoradd": (CUDA_SAMPLE, ["sh", "-c", "nvidia-smi -L; /cuda-samples/vectorAdd"], "gvisor-gpu", 1, None, None),
    "vectoradd-void": (CUDA_SAMPLE, ["sh", "-c", "nvidia-smi -L; /cuda-samples/vectorAdd"], "gvisor-gpu", 1, VOID, None),
    "no-limit-gpu-class": (PYTHON, probe(), "gvisor-gpu", 0, {"NVIDIA_VISIBLE_DEVICES": "all", "NVIDIA_DRIVER_CAPABILITIES": "all"}, None),
    "no-limit-gvisor": (PYTHON, probe(), "gvisor", 0, {"NVIDIA_VISIBLE_DEVICES": "all", "NVIDIA_DRIVER_CAPABILITIES": "all"}, None),
    "cdi-annotation": (PYTHON, probe(), "gvisor-gpu", 0, None, {"cdi.k8s.io/gpu207": "nvidia.com/gpu=all"}),
    "gpu-on-gvisor": (PYTHON, probe(), "gvisor", 1, None, None),
    "memory-write": (PYTHON, probe("write"), "gvisor-gpu", 1, None, None),
    "memory-read": (PYTHON, probe("read"), "gvisor-gpu", 1, None, None),
    # Runtime's gvisor-gpu-video class allows NVENC and NVDEC, and gvisor-gpu does
    # not, whatever the container asks for.
    "transcode": (FFMPEG, ["sh", "-c", TRANSCODE], "gvisor-gpu-video", 1, VIDEO, None),
    "nvenc-without-video": (FFMPEG, ["sh", "-c", SHORT_ENCODE], "gvisor-gpu-video", 1,
                            {"NVIDIA_VISIBLE_DEVICES": "void", "NVIDIA_DRIVER_CAPABILITIES": "compute,utility"}, None),
    "graphics-request": (PYTHON, probe(), "gvisor-gpu", 1, {"NVIDIA_DRIVER_CAPABILITIES": "compute,utility,graphics"}, None),
    "nvenc-on-compute-class": (FFMPEG, ["sh", "-c", NO_NVENC], "gvisor-gpu", 1, VIDEO, None),
    "nvenc-sessions": (FFMPEG, sessions(12), "gvisor-gpu-video", 1, VIDEO, None),
    # GeForce cards allow 12 sessions on the whole machine: exactly 12 of 16
    # succeed there, and all 16 on a datacenter card.
    "nvenc-limit": (FFMPEG, sessions(16), "gvisor-gpu-video", 1, VIDEO, None),
    # Without a second GPU, blind still tests the driver's rule. With one, start
    # reach once hold logs "holding the GPU": it must be refused that GPU, and
    # finish while hold still runs.
    "blind": (PYTHON, ["python3", "-c", REACH, "blind"], "gvisor-gpu", 1, VOID, None),
    "blind-video": (PYTHON, ["python3", "-c", REACH, "blind"], "gvisor-gpu-video", 1, VOID, None),
    "hold": (PYTHON, probe("hold"), "gvisor-gpu", 1, VOID, None),
    "reach": (PYTHON, ["python3", "-c", REACH, "reach"], "gvisor-gpu", 1, VOID, None),
    "reach-video": (PYTHON, ["python3", "-c", REACH, "reach"], "gvisor-gpu-video", 1, VOID, None),
    "two-gpus": (PYTHON, probe(), "gvisor-gpu", 2, VOID, None),
    "cpu-on-gpu-class": (PYTHON, ["python3", "-c", "print('cpu pod ran')"], "gvisor-gpu", 0, None, None),
}


def pod(test, namespace="gpu207"):
    image, command, runtime, gpus, env, annotations = TESTS[test]
    name = "lp-app-%s-%s" % (secrets.token_hex(10), secrets.token_hex(16))
    container = {
        "name": "app", "image": image, "command": command,
        "securityContext": {
            "runAsNonRoot": True, "runAsUser": 65532, "runAsGroup": 65532, "readOnlyRootFilesystem": True,
            "allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]},
            "seccompProfile": {"type": "RuntimeDefault"},
        },
        "volumeMounts": [{"name": "tmp", "mountPath": "/tmp"}],
    }
    if env:
        container["env"] = [{"name": k, "value": v} for k, v in env.items()]
    if gpus:
        container["resources"] = {"limits": {"nvidia.com/gpu": str(gpus)}}
    metadata = {"name": name, "namespace": namespace, "labels": {"livepeer.io/instance": name, "gpu207/test": test},
                "finalizers": ["livepeer.io/app-incarnation"]}
    if annotations:
        metadata["annotations"] = annotations
    return {"apiVersion": "v1", "kind": "Pod", "metadata": metadata, "spec": {
        "runtimeClassName": runtime, "restartPolicy": "Never", "serviceAccountName": "livepeer-app",
        "automountServiceAccountToken": False, "containers": [container], "volumes": [{"name": "tmp", "emptyDir": {}}]}}


def namespace(policy):
    spec = policy["spec"]
    spec["matchConstraints"]["namespaceSelector"] = {"matchLabels": {"livepeer.io/gpu207": "true"}}
    for name, dropped in (("GPU", lambda r: "nvidia.com/gpu" in r["expression"]),
                          ("update", lambda r: r["expression"].startswith("request.operation != 'UPDATE'"))):
        kept = [r for r in spec["validations"] if not dropped(r)]
        if len(kept) != len(spec["validations"]) - 1:
            sys.exit("expected one %s rule in livepeer-app-pods, found %d" % (name, len(spec["validations"]) - len(kept)))
        spec["validations"] = kept
    return [
        {"apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingAdmissionPolicy",
         "metadata": {"name": "gpu207-app-pods"}, "spec": spec},
        {"apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingAdmissionPolicyBinding",
         "metadata": {"name": "gpu207-app-pods"}, "spec": {"policyName": "gpu207-app-pods", "validationActions": ["Deny"]}},
        {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "gpu207", "labels": {
            "livepeer.io/gpu207": "true", "pod-security.kubernetes.io/enforce": "restricted",
            "pod-security.kubernetes.io/enforce-version": "v1.37"}}},
        {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "livepeer-app", "namespace": "gpu207"},
         "automountServiceAccountToken": False},
    ]


def main(argv):
    if argv[:1] == ["namespace"]:
        items = namespace(json.load(sys.stdin))
    elif argv[:1] == ["pods"] and len(argv) > 1 and all(t in TESTS for t in argv[1:]):
        items = [pod(t) for t in argv[1:]]
    else:
        sys.exit(__doc__ + "\nTests: " + ", ".join(TESTS))
    json.dump({"apiVersion": "v1", "kind": "List", "items": items}, sys.stdout, indent=1)
    print()


if __name__ == "__main__":
    main(sys.argv[1:])
