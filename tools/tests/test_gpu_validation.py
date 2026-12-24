"""docs/gpu-validation's tests, against a stand-in for the NVIDIA driver."""
import contextlib
import ctypes
import importlib.util
import io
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
    those files the process holds open. A leaky driver ignores the latter."""

    def __init__(self, reach, gpus, leaky=False, broken=()):
        self.reach, self.gpus, self.leaky, self.broken = reach, gpus, leaky, broken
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
            value.status = 0 if minor not in self.broken and (held or self.leaky) else 0x1B
        else:
            raise AssertionError(number)


class GPUReach(unittest.TestCase):
    def run_test(self, mode, gpus=(0, 1), own=(0,), **driver):
        reach = load('gpureach')
        fake = Driver(reach, gpus, **driver)
        out = io.StringIO()
        paths = ['/dev/nvidiactl', '/dev/nvidia-uvm', *(f'/dev/nvidia{n}' for n in own)]
        with mock.patch.object(reach.os, 'open', fake.open), mock.patch.object(reach.os, 'close', fake.close), \
                mock.patch.object(reach.fcntl, 'ioctl', fake.ioctl), mock.patch.object(reach.glob, 'glob', return_value=paths), \
                contextlib.redirect_stdout(out):
            status = reach.main(mode)
        self.assertEqual(fake.files, {}, 'left files open')
        return status, out.getvalue()

    def test_another_apps_gpu_is_refused(self):
        for own, other in ((0, 1), (1, 0)):
            status, out = self.run_test('reach', own=(own,))
            self.assertEqual(status, 0, out)
            self.assertIn(f'GPU {own}: usable\n', out)
            self.assertIn(f'GPU {other}: refused (use: driver status 0x1b)\n', out)
            self.assertTrue(out.endswith(f'ok: refused [{other}]\n'), out)

    def test_broken_isolation_is_noticed(self):
        for mode, beyond in (('reach', '[1]'), ('blind', '[0, 1]')):
            status, out = self.run_test(mode, leaky=True)
            self.assertEqual(status, 1, out)
            self.assertIn(f'FAILED: usable without their device file: {beyond}\n', out)

    def test_one_gpu_tests_only_the_rule(self):
        self.assertEqual(self.run_test('blind', gpus=(0,)), (0, mock.ANY))
        status, out = self.run_test('reach', gpus=(0,))
        self.assertEqual(status, 2, out)
        self.assertIn('INCONCLUSIVE: the driver lists no GPU beyond', out)

    def test_a_container_that_cannot_use_its_own_gpu_proves_nothing(self):
        status, out = self.run_test('reach', broken=(0,))
        self.assertEqual(status, 2, out)
        self.assertIn('INCONCLUSIVE: the container cannot use its own GPU', out)

    def test_no_driver(self):
        reach = load('gpureach')
        with mock.patch.object(reach.glob, 'glob', return_value=[]), contextlib.redirect_stdout(io.StringIO()), \
                mock.patch.object(reach.os, 'open', side_effect=FileNotFoundError(2, 'No such file or directory')):
            self.assertEqual(reach.main('reach'), 3)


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
                self.assertNotIn('@SESSIONS@', container['command'][2])
        self.assertEqual(pods['two-gpus']['containers'][0]['resources'], {'limits': {'nvidia.com/gpu': '2'}})
        self.assertEqual({pods[n]['runtimeClassName'] for n in ('reach-video', 'blind-video')}, {'gvisor-gpu-video'})


if __name__ == '__main__':
    unittest.main()
