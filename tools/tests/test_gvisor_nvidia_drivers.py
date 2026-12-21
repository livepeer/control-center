import contextlib
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('gvisor_nvidia_drivers', ROOT / 'tools/gvisor-nvidia-drivers.py')
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)

VERSION = 'release-20261207.2'


def archive(runsc):
    """A gVisor-like archive whose runsc is the given shell script."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode='w:bz2') as tar:
        for name, body, mode in (('runsc', runsc, 0o755), ('gvisor-bin/gvisor_sentry', '', 0o755)):
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(body), mode
            tar.addfile(info, io.BytesIO(body.encode()))
    return buffer.getvalue()


class Release:
    """Serves SHA512SUMS and the archive in place of GitHub."""

    def __init__(self, runsc="#!/bin/sh\nprintf '580.65.06\\n535.129.03\\n'\n", sums=None):
        self.archive = archive(runsc)
        digest = hashlib.sha512(self.archive).hexdigest()
        self.sha512 = digest
        self.sums = sums if sums is not None else f'{"0" * 128}  gvisor-aarch64.tar.bz2\n{digest}  {tool.ASSET}\n'

    def fetch(self, url, limit, attempts=3):
        assert url.startswith(f'{tool.RELEASES}/{VERSION}/'), url
        return self.sums.encode() if url.endswith('/SHA512SUMS') else self.archive


class GVisorNVIDIADrivers(unittest.TestCase):
    def test_pinned_version_is_read_from_the_installer(self):
        self.assertEqual(tool.pinned_version(ROOT), json.loads((ROOT / tool.OUTPUT).read_text())['gvisor'])
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'runtime').mkdir()
            for text in ("", "GVISOR_VERSION='latest'\n", f"GVISOR_VERSION='{VERSION}'\n" * 2):
                (root / tool.BOOTSTRAP).write_text(text)
                with self.assertRaises(tool.CheckError):
                    tool.pinned_version(root)

    def test_render_sorts_numerically_and_rejects_unexpected_output(self):
        text = tool.render(VERSION, 'a' * 128, ['580.65.06', '535.129.03', '1000.1.1', '580.65.06'])
        self.assertEqual(json.loads(text), {'gvisor': VERSION, 'archive_sha512': 'a' * 128,
                                            'nvidia_drivers': ['535.129.03', '580.65.06', '1000.1.1']})
        self.assertTrue(text.endswith('}\n'))
        for drivers in ([], ['535.129.03', 'Usage:'], ['535'], ['535.129.03.1']):
            with self.assertRaises(tool.CheckError):
                tool.render(VERSION, 'a' * 128, drivers)

    def test_committed_file_is_rendered_form(self):
        committed = (ROOT / tool.OUTPUT).read_text()
        data = json.loads(committed)
        self.assertEqual(committed, tool.render(data['gvisor'], data['archive_sha512'], data['nvidia_drivers']))

    def test_supported_drivers_verifies_and_runs_the_release(self):
        release = Release()
        with mock.patch.object(tool, 'fetch', release.fetch):
            self.assertEqual(tool.supported_drivers(VERSION), (release.sha512, ['580.65.06', '535.129.03']))
            self.assertEqual(tool.supported_drivers(VERSION, release.sha512)[0], release.sha512)
            with self.assertRaisesRegex(tool.CheckError, 'changed since'):
                tool.supported_drivers(VERSION, 'b' * 128)
        for sums in ('', f'{"0" * 128}  {tool.ASSET}\n', f'{"0" * 128}  {tool.ASSET}\n' * 2, f'short  {tool.ASSET}\n',
                     f'{"0" * 128}  other/{tool.ASSET}\n'):
            with mock.patch.object(tool, 'fetch', Release(sums=sums).fetch):
                with self.assertRaises(tool.CheckError, msg=sums):
                    tool.supported_drivers(VERSION)
        failing = Release(runsc='#!/bin/sh\necho "sidecar gvisor_sentry not found" >&2\nexit 128\n')
        with mock.patch.object(tool, 'fetch', failing.fetch):
            with self.assertRaisesRegex(tool.CheckError, 'exited 128: sidecar gvisor_sentry not found'):
                tool.supported_drivers(VERSION)

    def test_check_exit_codes(self):
        release = Release()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'runtime').mkdir()
            (root / tool.BOOTSTRAP).write_text(f"GVISOR_VERSION='{VERSION}'\n")
            output = root / tool.OUTPUT

            def run(argv, release=release):
                with mock.patch.object(tool, 'ROOT', root), mock.patch.object(tool, 'fetch', release.fetch), \
                        contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    return tool.main(argv)

            self.assertEqual(run(['--check']), 1)
            self.assertEqual(run([]), 0)
            self.assertEqual(json.loads(output.read_text())['nvidia_drivers'], ['535.129.03', '580.65.06'])
            self.assertEqual(run(['--check']), 0)
            stale = json.loads(output.read_text())
            stale['nvidia_drivers'] = ['535.129.03']
            output.write_text(json.dumps(stale, indent=2) + '\n')
            self.assertEqual(run(['--check']), 1)
            # A release archive replaced under the same version is refused.
            self.assertEqual(run(['--check'], Release(runsc="#!/bin/sh\necho 535.129.03\n")), 2)
            corrupt = Release()
            corrupt.archive = corrupt.archive[:40]
            corrupt.sums = f'{hashlib.sha512(corrupt.archive).hexdigest()}  {tool.ASSET}\n'
            self.assertEqual(run([], corrupt), 2)


if __name__ == '__main__':
    unittest.main()
