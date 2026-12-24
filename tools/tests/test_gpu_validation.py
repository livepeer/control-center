"""docs/gpu-validation's tests, against a stand-in for the NVIDIA driver."""
import contextlib
import ctypes
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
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

    def __init__(self, reach, gpus, leaky=False, broken=(), status=0x1B):
        self.reach, self.gpus, self.leaky, self.broken, self.status = reach, gpus, leaky, broken, status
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
            self.assertIn(f'  GPU {own}: usable\n', out)
            self.assertIn(f'  GPU {other}: refused (use: driver status 0x1b)\n', out)
            self.assertTrue(out.endswith(f'ok: refused [{other}]\n'), out)

    def test_broken_isolation_is_noticed(self):
        for mode in ('reach', 'blind'):
            for leaky in (True, 'any'):
                status, out = self.run_test(mode, leaky=leaky)
                self.assertEqual(status, 1, out)
                self.assertTrue(out.endswith('FAILED: usable without their device file: [1]\n'), out)
        # With one GPU, only blind can tell.
        status, out = self.run_test('blind', gpus=(0,), leaky=True)
        self.assertEqual(status, 1, out)
        self.assertTrue(out.endswith('FAILED: usable without their device file: [0]\n'), out)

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


class TestPods(unittest.TestCase):
    def test_a_broken_gpu_is_no_refused_encoder(self):
        script = load('test-pods').TESTS['nvenc-on-compute-class'][1][2]
        for card, smi, cuda, nvenc, status, text in (('L4', 0, 0, 1, 0, 'ok if transcode passed'), ('L4', 0, 0, 0, 1, 'FAILED: '), ('L4', 9, 0, 1, 2, 'INCONCLUSIVE: '),
                                                     ('L4', 0, 1, 1, 2, 'INCONCLUSIVE: '), ('GeForce RTX 4090', 0, 0, 1, 2, 'INCONCLUSIVE: ')):
            with self.subTest(card=card, smi=smi, cuda=cuda, nvenc=nvenc), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                for name, body in (('nvidia-smi', f'echo "GPU 0: NVIDIA {card}"; exit {smi}'),
                                   ('ffmpeg', f'case "$*" in *h264_nvenc*) exit {nvenc};; *"-init_hw_device cuda"*mpeg4*) exit {cuda};; esac; exit 99')):
                    (root / name).write_text('#!/bin/sh\n' + body + '\n')
                    (root / name).chmod(0o755)
                result = subprocess.run(['sh', '-c', script], capture_output=True, text=True, env={'PATH': f'{root}:/usr/bin:/bin'})
                self.assertEqual(result.returncode, status, result.stdout)
                self.assertTrue(result.stdout.startswith(text), result.stdout)

    def test_the_session_limit(self):
        # Time runs 20 times faster, so a 20 s encode takes a second.
        pods = load('test-pods')
        limit, other = 'OpenEncodeSessionEx failed: incompatible client key (21)', 'pthread_create failed: Resource temporarily unavailable'
        for card, allowed, error, status in (('GeForce RTX 4090', 12, limit, 0), ('GeForce RTX 4090', 13, limit, 1), ('GeForce RTX 4090', 11, limit, 1),
                                             ('GeForce RTX 4090', 12, other, 2), ('L4', 16, limit, 0), ('L4', 12, limit, 1), ('L4', 15, other, 2)):
            with self.subTest(card=card, allowed=allowed, error=error), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                for name, script in (('nvidia-smi', f'echo "GPU 0: NVIDIA {card} (UUID: GPU-0)"'),
                                     ('date', "/usr/bin/env -i /bin/date +%s%N | awk '{printf \"%.3f\\n\", $1 / 5e7}'"),
                                     ('ffmpeg', # The shell's noclobber creates a file atomically; not every mkdir does.
                                                f'for n in $(seq {allowed}); do (set -C; : > "{root}/session.$n") 2>/dev/null && exec sleep 1; done\n'
                                                f'echo "{error}" >&2; exit 1')):
                    (root / name).write_text('#!/bin/sh\n' + script + '\n')
                    (root / name).chmod(0o755)
                (root / 'work').mkdir()
                script = pods.TESTS['nvenc-limit'][1][2].replace('cd /tmp', f'cd {root}/work', 1)
                result = subprocess.run(['sh', '-c', script], capture_output=True, text=True, env={'PATH': f'{root}:/usr/bin:/bin'})
                self.assertIn(f'NVENC sessions succeeded: {allowed} of 16', result.stdout)
                self.assertEqual(result.returncode, status, result.stdout + result.stderr)
                self.assertEqual(error in result.stdout, allowed < 16)
                # Without the card's name, no count is known to be right.
                (root / 'nvidia-smi').write_text('#!/bin/sh\nexit 9\n')
                result = subprocess.run(['sh', '-c', script], capture_output=True, text=True, env={'PATH': f'{root}:/usr/bin:/bin'})
                self.assertEqual((result.returncode, result.stdout), (2, 'INCONCLUSIVE: nvidia-smi does not name the GPU\n'))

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
        self.assertEqual({n for n, spec in pods.items() if spec['runtimeClassName'] == 'gvisor-gpu-video'},
                         {'transcode', 'nvenc-without-video', 'nvenc-sessions', 'nvenc-limit', 'reach-video', 'blind-video'})


if __name__ == '__main__':
    unittest.main()
