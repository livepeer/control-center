# Tries to use every GPU of the machine from inside an app container, as a
# hostile app would: it asks the NVIDIA driver through /dev/nvidiactl instead of
# using CUDA, which stops at the GPUs it was given.
#
# The driver lets a process use a GPU only while the process holds that GPU's
# device file open (nv_is_gpu_accessible in NVIDIA's open kernel modules). Under
# gVisor the process is the sandbox, and nvproxy passes these requests on.
#
#   reach  opens the container's own GPU files first, as CUDA does. Only the GPUs
#          behind them may then be usable. Its own GPU shows that the requests work.
#   blind  shows the same, then closes them again. From then on no GPU may be
#          usable, which tests the driver's rule on a machine with a single GPU.
#
# A second argument says how many GPUs the container asked for, 1 by default. It
# must not have device files of more: the driver would let it use those as well.
# One container cannot tell whether another was given the same GPU. For that,
# compare its own device files with those that the other test prints.
#
# Only the driver's answer that permission is missing counts as a refusal; any
# other error says nothing about the rule.
#
# Exit status: 0 the rule held, 1 a GPU was usable that must not be, 2 the test
# could not tell, 3 the driver could not be asked.
import ctypes as c
import fcntl
import glob
import os
import re
import sys

ROOT, DEVICE = 0x0, 0x80  # NV01_ROOT, NV01_DEVICE_0
ATTACH_IDS, GET_ID_INFO = 0x215, 0x205  # NV0000_CTRL_CMD_GPU_*
CARD_INFO, RM_CONTROL, RM_ALLOC = 200, 0x2A, 0x2B  # NV_ESC_*
MAX_GPUS, NO_GPU = 32, 0xFFFFFFFF
NO_PERMISSION = 0x1B  # NV_ERR_INSUFFICIENT_PERMISSIONS
u8, u16, u32, u64 = c.c_uint8, c.c_uint16, c.c_uint32, c.c_uint64


def struct(name, *fields):
    return type(name, (c.Structure,), {"_fields_": list(fields)})


# From the driver's nv-ioctl.h, nvos.h, cl0080.h and ctrl0000gpu.h.
Card = struct("nv_ioctl_card_info_t", ("valid", u8), ("domain", u32), ("bus", u8), ("slot", u8), ("function", u8),
              ("vendor", u16), ("device", u16), ("gpu_id", u32), ("interrupt", u16), ("reg_address", u64),
              ("reg_size", u64), ("fb_address", u64), ("fb_size", u64), ("minor", u32), ("name", u8 * 10))
Alloc = struct("NVOS21_PARAMETERS", ("root", u32), ("parent", u32), ("new", u32), ("cls", u32), ("params", u64),
               ("size", u32), ("status", u32))
Control = struct("NVOS54_PARAMETERS", ("client", u32), ("object", u32), ("cmd", u32), ("flags", u32), ("params", u64),
                 ("size", u32), ("status", u32))
Device = struct("NV0080_ALLOC_PARAMETERS", ("device", u32), ("share", u32), ("target_client", u32),
                ("target_device", u32), ("flags", u32), ("va_size", u64), ("va_start", u64), ("va_limit", u64), ("va_mode", u32))
Attach = struct("NV0000_CTRL_GPU_ATTACH_IDS_PARAMS", ("ids", u32 * MAX_GPUS), ("failed", u32))
IdInfo = struct("NV0000_CTRL_GPU_GET_ID_INFO_V2_PARAMS", ("gpu_id", u32), ("gpu_flags", u32), ("device", u32),
                ("subdevice", u32), ("sli", u32), ("board", u32), ("instance", u32), ("numa", c.c_int32))


class Failed(Exception):
    def __init__(self, what, status):
        super().__init__("%s: driver status 0x%x" % (what, status))
        self.refused = status == NO_PERMISSION


def ioctl(fd, number, value):
    """_IOWR('F', number, value), as the driver numbers its requests."""
    fcntl.ioctl(fd, 3 << 30 | c.sizeof(value) << 16 | ord("F") << 8 | number, value)


def checked(what, value):
    if value.status:
        raise Failed(what, value.status)
    return value


def cards(fd):
    """The driver's list of every GPU on the machine, by its device file's number."""
    found = (Card * MAX_GPUS)()
    ioctl(fd, CARD_INFO, found)
    return {card.minor: card for card in found if card.valid}


def use(gpu_id):
    """Allocates a device object on the GPU, the first step to anything on it."""
    fd = os.open("/dev/nvidiactl", os.O_RDWR)
    try:
        client = Alloc(cls=ROOT)
        ioctl(fd, RM_ALLOC, client)
        root = checked("client", client).new

        def control(what, cmd, params):
            request = Control(client=root, object=root, cmd=cmd, params=c.addressof(params), size=c.sizeof(params))
            ioctl(fd, RM_CONTROL, request)
            checked(what, request)

        attach = Attach(failed=NO_GPU)
        attach.ids[:] = [gpu_id] + [NO_GPU] * (MAX_GPUS - 1)
        control("attach", ATTACH_IDS, attach)
        info = IdInfo(gpu_id=gpu_id)
        control("look up", GET_ID_INFO, info)
        params = Device(device=info.device)
        device = Alloc(root=root, parent=root, new=0xCAFE0080, cls=DEVICE, params=c.addressof(params), size=c.sizeof(params))
        ioctl(fd, RM_ALLOC, device)
        checked("use", device)
    finally:
        os.close(fd)  # the driver frees the client with its file


def attempt(found):
    results = {}
    for gpu, card in sorted(found.items()):
        detail = ""
        try:
            use(card.gpu_id)
            results[gpu] = "usable"
        except (Failed, OSError) as e:
            results[gpu], detail = "refused" if getattr(e, "refused", False) else "failed", " (%s)" % e
        print("  GPU %d: %s%s" % (gpu, results[gpu], detail))
    return results


def refusals(results, held):
    """Whether every GPU was refused but those whose device files are open."""
    beyond = sorted(set(results) - held)
    usable = [gpu for gpu in beyond if results[gpu] == "usable"]
    failed = [gpu for gpu in beyond if results[gpu] == "failed"]
    if usable:
        return 1, "FAILED: usable without their device file: %s" % usable
    if failed:
        return 2, "INCONCLUSIVE: failed for another reason than permission: %s" % failed
    return 0, "ok: refused %s" % beyond


def main(mode, asked=1):
    if mode not in ("reach", "blind"):
        sys.exit("choose reach or blind")
    own = {int(m[1]) for m in (re.fullmatch(r"/dev/nvidia(\d+)", path) for path in glob.glob("/dev/nvidia*")) if m}
    print("own device files:", sorted(own))
    if len(own) > asked:
        print("FAILED: the container has device files of %d GPUs, and asked for %d" % (len(own), asked))
        return 1
    held = []
    try:
        for gpu in sorted(own):
            held.append(os.open("/dev/nvidia%d" % gpu, os.O_RDWR))
        fd = os.open("/dev/nvidiactl", os.O_RDWR)
        found = cards(fd)
        os.close(fd)
    except OSError as e:
        print("cannot ask the driver:", e)
        for file in held:
            os.close(file)
        return 3
    print("the driver lists:", {gpu: "%04x:%02x:%02x.%d" % (card.domain, card.bus, card.slot, card.function)
                                for gpu, card in sorted(found.items())})
    print("with the container's own device files open:")
    results = attempt(found)
    verdicts = [refusals(results, own)]
    if not own or any(results.get(gpu) != "usable" for gpu in own):
        verdicts.append((2, "INCONCLUSIVE: the container cannot use a GPU of its own, so a refusal says nothing"))
    for file in held:
        os.close(file)
    if mode == "blind":
        print("with none open:")
        verdicts.append(refusals(attempt(found), set()))
    elif not set(results) - own:
        verdicts.append((2, "INCONCLUSIVE: the driver lists no GPU beyond the container's own"))
    # The worst counts: a failure, then what could not be told.
    status, text = max(reversed(verdicts), key=lambda v: (0, 2, 1)[v[0]])
    print(text)
    return status


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "reach", int(sys.argv[2]) if len(sys.argv) > 2 else 1))
