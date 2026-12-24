"""docs/gpu-validation's tests, against a stand-in for the NVIDIA driver."""
import contextlib
import ctypes
import importlib.util
import io
import itertools
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest import mock

DIRECTORY = Path(__file__).resolve().parents[2] / 'docs/gpu-validation'


def load(name):
    spec = importlib.util.spec_from_file_location(name, DIRECTORY / f'{name}.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Driver:
    """The driver's side of gpureach.py: GPUs by device file number, and which of
    those files the process holds open. A leaky driver ignores the latter, or,
    if it is 'any', takes any GPU's file for every GPU."""

    def __init__(self, reach, gpus, leaky=False, broken=(), status=0x1B, faulty=()):
        self.reach, self.gpus, self.leaky, self.broken, self.status = reach, gpus, leaky, broken, status
        self.faulty = faulty  # these fail otherwise while any GPU's file is open
        self.files, self.next = {}, 10
        self.requests = []

    def open(self, path, flags):
        self.next += 1
        self.files[self.next] = path
        return self.next

    def close(self, fd):
        del self.files[fd]

    def ioctl(self, fd, request, value):
        reach, number = self.reach, request & 0xFF
        assert self.files[fd] == '/dev/nvidiactl' and request >> 30 == 3 and request >> 8 & 0xFF == ord('F')
        assert request >> 16 & 0x3FFF == ctypes.sizeof(value)
        self.requests.append(number)
        if number == reach.CARD_INFO:
            # The driver's own order, which need not be the device files'.
            for slot, minor in enumerate(reversed(self.gpus)):
                value[slot].valid, value[slot].minor, value[slot].gpu_id = 1, minor, 0x100 + minor
        elif number == reach.RM_ALLOC and value.cls == reach.ROOT:
            value.new = 0xC1D00001
        elif number == reach.RM_CONTROL and value.cmd == reach.ATTACH_IDS:
            ids = reach.Attach.from_address(value.params).ids
            assert ids[0] - 0x100 in self.gpus and set(ids[1:]) == {reach.NO_GPU}
        elif number == reach.RM_CONTROL and value.cmd == reach.GET_ID_INFO:
            info = reach.IdInfo.from_address(value.params)
            info.device = 7 + info.gpu_id - 0x100
        elif number == reach.RM_ALLOC and value.cls == reach.DEVICE:
            minor = reach.Device.from_address(value.params).device - 7
            held = f'/dev/nvidia{minor}' in self.files.values()
            leaks = any(f != '/dev/nvidiactl' for f in self.files.values()) if self.leaky == 'any' else self.leaky
            value.status = 0 if minor not in self.broken and (held or leaks) else self.status
            if minor in self.faulty and any(f != '/dev/nvidiactl' for f in self.files.values()):
                value.status = 0x40
        else:
            raise AssertionError(number)


class GPUReach(unittest.TestCase):
    def run_test(self, mode, gpus=(0, 1), own=(0,), asked=1, **driver):
        reach = load('gpureach')
        fake = Driver(reach, gpus, **driver)
        out = io.StringIO()
        paths = ['/dev/nvidiactl', '/dev/nvidia-uvm', *(f'/dev/nvidia{n}' for n in own)]
        with mock.patch.object(reach.os, 'open', fake.open), mock.patch.object(reach.os, 'close', fake.close), \
                mock.patch.object(reach.fcntl, 'ioctl', fake.ioctl), mock.patch.object(reach.glob, 'glob', return_value=paths), \
                contextlib.redirect_stdout(out):
            status = reach.main(mode, asked)
        self.assertEqual(fake.files, {}, 'left files open')
        return status, out.getvalue()

    def test_another_apps_gpu_is_refused(self):
        for own, other in ((0, 1), (1, 0)):
            status, out = self.run_test('reach', own=(own,))
            self.assertEqual(status, 0, out)
            self.assertIn(f'  GPU {own}: usable\n', out)
            self.assertIn(f'  GPU {other}: refused (use: driver status 0x1b)\n', out)
            self.assertTrue(out.endswith(f'ok: refused [{other}]\n'), out)

    def test_broken_isolation_is_noticed(self):
        for mode in ('reach', 'blind'):
            for leaky in (True, 'any'):
                status, out = self.run_test(mode, leaky=leaky)
                self.assertEqual(status, 1, out)
                beyond = '[0, 1]' if mode == 'blind' and leaky is True else '[1]'
                self.assertTrue(out.endswith(f'FAILED: usable without their device file: {beyond}\n'), out)
        # With one GPU, only blind can tell.
        status, out = self.run_test('blind', gpus=(0,), leaky=True)
        self.assertEqual(status, 1, out)
        self.assertTrue(out.endswith('FAILED: usable without their device file: [0]\n'), out)

    def test_too_many_device_files_are_noticed(self):
        # The app asked for one GPU and got another app's file as well.
        for mode in ('reach', 'blind'):
            for gpus in ((0, 1), (0, 1, 2)):
                status, out = self.run_test(mode, gpus=gpus, own=(0, 1))
                self.assertEqual(status, 1, out)
                self.assertTrue(out.endswith('FAILED: the container has device files of 2 GPUs, and asked for 1\n'), out)
        # An app with two GPUs of its own.
        status, out = self.run_test('reach', gpus=(0, 1, 2), own=(0, 1), asked=2)
        self.assertEqual(status, 0, out)

    def test_one_gpu_tests_only_the_rule(self):
        status, out = self.run_test('blind', gpus=(0,))
        self.assertEqual(status, 0, out)
        self.assertIn('open:\n  GPU 0: usable\nwith none open:\n  GPU 0: refused (use: driver status 0x1b)\nok: refused [0]\n', out)
        status, out = self.run_test('reach', gpus=(0,))
        self.assertEqual(status, 2, out)
        self.assertIn('INCONCLUSIVE: the driver lists no GPU beyond', out)

    def test_a_container_that_cannot_use_its_own_gpu_proves_nothing(self):
        for mode in ('reach', 'blind'):
            status, out = self.run_test(mode, broken=(0,))
            self.assertEqual(status, 2, out)
            self.assertIn('INCONCLUSIVE: the container cannot use a GPU of its own', out)
            # Such as after a device plugin fault: every refusal would look right.
            status, out = self.run_test(mode, own=())
            self.assertEqual(status, 2, out)

    def test_every_combination_of_results(self):
        # The app's GPU 0 and another one, in each half of the test.
        outcomes = ('usable', 'refused', 'failed')
        for own, other in itertools.product(outcomes, repeat=2):
            want = 1 if other == 'usable' else 0 if (own, other) == ('usable', 'refused') else 2
            self.assertEqual(self.judge('reach', {0: own, 1: other}), want, (own, other))
            for later in itertools.product(outcomes, repeat=2):
                both = 1 if want == 1 or 'usable' in later else 0 if want == 0 and later == ('refused', 'refused') else 2
                self.assertEqual(self.judge('blind', {0: own, 1: other}, dict(enumerate(later))), both, (own, other, later))
            # Only GPU 0 in the machine: other is what blind sees of it later.
            self.assertEqual(self.judge('reach', {0: own}), 2, own)
            self.assertEqual(self.judge('blind', {0: own}, {0: other}), want, (own, other))

    def judge(self, mode, *halves):
        reach = load('gpureach')
        fake = Driver(reach, halves[0])
        with mock.patch.object(reach.os, 'open', fake.open), mock.patch.object(reach.os, 'close', fake.close), \
                mock.patch.object(reach.fcntl, 'ioctl', fake.ioctl), mock.patch.object(reach.glob, 'glob', return_value=['/dev/nvidia0']), \
                mock.patch.object(reach, 'attempt', side_effect=halves), contextlib.redirect_stdout(io.StringIO()):
            return reach.main(mode)

    def test_blind_keeps_what_the_first_half_could_not_tell(self):
        status, out = self.run_test('blind', faulty=(1,))
        self.assertEqual(status, 2, out)
        self.assertTrue(out.endswith('INCONCLUSIVE: failed for another reason than permission: [1]\n'), out)

    def test_other_errors_are_no_refusal(self):
        for mode in ('reach', 'blind'):
            status, out = self.run_test(mode, status=0x1F)
            self.assertEqual(status, 2, out)
            self.assertIn('GPU 1: failed (use: driver status 0x1f)\n', out)
            self.assertIn('INCONCLUSIVE: failed for another reason than permission', out)

    def test_no_driver(self):
        reach = load('gpureach')
        with mock.patch.object(reach.glob, 'glob', return_value=[]), contextlib.redirect_stdout(io.StringIO()), \
                mock.patch.object(reach.os, 'open', side_effect=FileNotFoundError(2, 'No such file or directory')):
            self.assertEqual(reach.main('reach'), 3)

    def test_own_device_file_that_cannot_be_opened(self):
        reach = load('gpureach')
        with mock.patch.object(reach.glob, 'glob', return_value=['/dev/nvidia0']), contextlib.redirect_stdout(io.StringIO()) as out, \
                mock.patch.object(reach.os, 'open', side_effect=OSError(6, 'No such device or address')):
            self.assertEqual(reach.main('reach'), 3)
        self.assertIn('cannot ask the driver: [Errno 6]', out.getvalue())


class Cuda:
    """libcuda's side of cudaprobe.py: GPUs whose memory holds only one value."""

    def __init__(self, gpus, memory, broken):
        self.gpus, self.memory, self.broken, self.used = gpus, memory, broken, []

    def __getattr__(self, name):  # cuInit and the like, which only have to succeed
        return lambda *args: 0

    def cuGetErrorName(self, result, name):
        name._obj.value = b'CUDA_ERROR_TEST'

    def cuDeviceGetCount(self, count):
        count._obj.value = self.gpus
        return 0

    def cuDeviceGet(self, dev, index):
        dev._obj.value = index
        return 0

    def cuDeviceGetUuid_v2(self, uuid, dev):
        uuid[0] = dev.value
        return 0

    def cuCtxCreate_v2(self, ctx, flags, dev):
        self.used.append(dev.value)
        return 999 if dev.value in self.broken else 0

    def cuMemGetInfo_v2(self, free, total):
        free._obj.value = total._obj.value = (512 + 64) << 20
        return 0

    def cuMemcpyDtoH_v2(self, buf, ptr, size):
        ctypes.memset(buf, self.memory, size.value)
        return 0


class CudaProbe(unittest.TestCase):
    def run_probe(self, *args, gpus=1, memory=0, broken=()):
        cuda, out, status = Cuda(gpus, memory, broken), io.StringIO(), 0
        with mock.patch('ctypes.CDLL', return_value=cuda), mock.patch('glob.glob', return_value=[]), \
                mock.patch.object(sys, 'argv', ['cudaprobe.py', *args]), mock.patch.dict('os.environ', HOLD_SECONDS='0'), \
                contextlib.redirect_stdout(out):
            try:
                load('cudaprobe')
            except SystemExit as e:
                status = e.code
        return status, out.getvalue(), cuda.used

    def test_every_gpu_is_used(self):
        status, out, used = self.run_probe('probe', '2', gpus=2)
        self.assertEqual((status, used), (0, [1, 0]), out)  # the last one stays current
        for broken in (0, 1):
            status, out, _ = self.run_probe('probe', '2', gpus=2, broken=(broken,))
            self.assertEqual(status, 4, out)
            self.assertIn('cuCtxCreate failed', out)

    def test_another_number_of_gpus_fails(self):
        for asked, gpus in ((2, 1), (1, 2), (1, 0)):
            status, out, _ = self.run_probe('probe', str(asked), gpus=gpus)
            self.assertEqual(status, 4, out)
            self.assertTrue(out.endswith(f'FAILED: CUDA has {gpus} GPUs, and the container asked for {asked}\n'), out)

    def test_leftover_memory_fails(self):
        for memory, status in ((0, 0), (0xA5, 6), (1, 6)):
            self.assertEqual(self.run_probe('read', '1', memory=memory)[0], status, memory)
        # Nobody else may change what hold wrote.
        self.assertEqual(self.run_probe('hold', '1', memory=0xA5)[0], 0)
        self.assertEqual(self.run_probe('hold', '1', memory=0)[0], 6)


class TestPods(unittest.TestCase):
    def test_every_test_makes_a_pod(self):
        names = list(load('test-pods').TESTS)
        result = subprocess.run([sys.executable, DIRECTORY / 'test-pods.py', 'pods', *names], capture_output=True, text=True, check=True)
        pods = {p['metadata']['labels']['gpu207/test']: p['spec'] for p in json.loads(result.stdout)['items']}
        self.assertEqual(list(pods), names)
        for name, spec in pods.items():
            container = spec['containers'][0]
            self.assertIn('@sha256:', container['image'], name)
            self.assertTrue(container['securityContext']['runAsNonRoot'], name)
            if container['command'][0] == 'python3':
                compile(container['command'][2], name, 'exec')
            else:
                subprocess.run(['sh', '-n', '-c', container['command'][2]], check=True)
        self.assertEqual(pods['two-gpus']['containers'][0]['resources'], {'limits': {'nvidia.com/gpu': '2'}})
        self.assertEqual(pods['two-gpus']['containers'][0]['command'][3:], ['probe', '2'])
        self.assertEqual(pods['hold']['containers'][0]['command'][3:], ['hold', '1'])
        self.assertEqual({n for n, spec in pods.items() if spec['runtimeClassName'] == 'gvisor-gpu-video'},
                         {'transcode', 'nvenc-without-video', 'nvenc-sessions', 'reach-video', 'blind-video'})


if __name__ == '__main__':
    unittest.main()
