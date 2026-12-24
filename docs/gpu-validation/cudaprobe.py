# Probes GPU access from inside an app container through the CUDA driver API
# (libcuda via ctypes), so the image needs only Python, not a CUDA toolkit.
#
#   probe  lists NVIDIA device nodes, opens each of them and creates a CUDA context
#          on every GPU
#   write  also fills an allocation of nearly all free GPU memory with 0xA5 and
#          exits without freeing it
#   read   also reports how much of such an allocation holds 0xA5 or any nonzero
#          byte, and fails if any does
#   hold   fills its memory like write, then keeps it and the GPU for two minutes and
#          checks that nothing changed it, as the neighbour of another test
#
# A second argument says how many GPUs the container asked for, 1 by default; CUDA
# must find as many.
import ctypes
import glob
import os
import sys
import time

CHUNK = 64 << 20
HEADROOM = 512 << 20  # left free for the context and the driver

mode = sys.argv[1] if len(sys.argv) > 1 else "probe"
asked = int(sys.argv[2]) if len(sys.argv) > 2 else 1
print("dev nodes:", sorted(glob.glob("/dev/nvidia*") + glob.glob("/dev/dri/*")))
print("env NVIDIA_VISIBLE_DEVICES=%s NVIDIA_DRIVER_CAPABILITIES=%s"
      % (os.environ.get("NVIDIA_VISIBLE_DEVICES"), os.environ.get("NVIDIA_DRIVER_CAPABILITIES")))
for path in sorted(glob.glob("/dev/nvidia*")):
    if os.path.isdir(path):
        continue
    try:
        os.close(os.open(path, os.O_RDWR))
        print("open", path, "ok")
    except OSError as e:
        print("open", path, "failed:", e.strerror)
try:
    cuda = ctypes.CDLL("libcuda.so.1")
except OSError as e:
    print("libcuda not loadable:", e)
    sys.exit(3)


def check(result, what):
    if result != 0:
        name = ctypes.c_char_p()
        cuda.cuGetErrorName(result, ctypes.byref(name))
        print(what, "failed:", result, name.value)
        sys.exit(4)


check(cuda.cuInit(0), "cuInit")
count = ctypes.c_int()
check(cuda.cuDeviceGetCount(ctypes.byref(count)), "cuDeviceGetCount")
print("cuda devices:", count.value)
if count.value != asked:
    print("FAILED: CUDA has %d GPUs, and the container asked for %d" % (count.value, asked))
    sys.exit(4)
dev, ctx = ctypes.c_int(), ctypes.c_void_p()
for index in reversed(range(count.value)):  # ends with device 0, which the rest uses
    check(cuda.cuDeviceGet(ctypes.byref(dev), index), "cuDeviceGet")
    name = ctypes.create_string_buffer(100)
    check(cuda.cuDeviceGetName(name, 100, dev), "cuDeviceGetName")
    uuid = (ctypes.c_ubyte * 16)()
    check(cuda.cuDeviceGetUuid_v2(uuid, dev), "cuDeviceGetUuid")
    u = bytes(uuid).hex()
    print("device %d: %s GPU-%s-%s-%s-%s-%s" % (index, name.value.decode(), u[0:8], u[8:12], u[12:16], u[16:20], u[20:32]))
    check(cuda.cuCtxCreate_v2(ctypes.byref(ctx), 0, dev), "cuCtxCreate")
if mode in ("write", "read", "hold"):
    free, total = ctypes.c_size_t(), ctypes.c_size_t()
    check(cuda.cuMemGetInfo_v2(ctypes.byref(free), ctypes.byref(total)), "cuMemGetInfo")
    if free.value < HEADROOM + CHUNK:
        print("only %d MiB of GPU memory free; nothing to test" % (free.value >> 20))
        sys.exit(5)
    size = (free.value - HEADROOM) // CHUNK * CHUNK
    ptr = ctypes.c_uint64()
    check(cuda.cuMemAlloc_v2(ctypes.byref(ptr), ctypes.c_size_t(size)), "cuMemAlloc")
    print("allocated %.1f GiB of %.1f GiB free, %.1f GiB total" % (size / 2**30, free.value / 2**30, total.value / 2**30))
    buf = (ctypes.c_ubyte * CHUNK)()

    def scan():
        marked = nonzero = 0
        for offset in range(0, size, CHUNK):
            check(cuda.cuMemcpyDtoH_v2(buf, ctypes.c_uint64(ptr.value + offset), ctypes.c_size_t(CHUNK)), "cuMemcpyDtoH")
            data = bytes(buf)
            marked += data.count(0xA5)
            nonzero += CHUNK - data.count(0)
        return marked, nonzero

    if mode != "hold":  # it takes a while, and the neighbour waits for this GPU to be in use
        found = scan()
        print("fresh allocation: bytes equal to 0xA5 = %d, nonzero = %d" % found)
        if mode == "read" and any(found):
            print("FAILED: the allocation holds data of an earlier user")
            sys.exit(6)
    if mode in ("write", "hold"):
        check(cuda.cuMemsetD8_v2(ptr, ctypes.c_ubyte(0xA5), ctypes.c_size_t(size)), "cuMemsetD8")
        check(cuda.cuCtxSynchronize(), "cuCtxSynchronize")
    if mode == "write":
        print("wrote 0xA5 over the allocation; exiting without freeing")
    if mode == "hold":
        print("holding the GPU", flush=True)
        time.sleep(float(os.environ.get("HOLD_SECONDS", "120")))
        changed = size - scan()[0]
        print("bytes changed while holding it: %d" % changed)
        if changed:
            sys.exit(6)
print("probe done")
