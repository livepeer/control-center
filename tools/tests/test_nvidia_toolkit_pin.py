import contextlib
import importlib.util
import io
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('nvidia_toolkit_pin', ROOT / 'tools/nvidia-toolkit-pin.py')
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)

DIGEST = '59bd786c3d22f1ec03d8ce05c1f2df15022a547c27aaedee1e0aec93753aa690'
SUMS = (f'{DIGEST}  release-v1.20.3-stable/nvidia-container-toolkit_1.20.3_deb_amd64.tar.gz\n'
        f'{"f" * 64}  release-v1.20.3-stable/nvidia-container-toolkit_1.20.3_deb_arm64.tar.gz\n')


class PinTests(unittest.TestCase):
    def check(self, bootstrap, sums=SUMS):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'runtime').mkdir()
            (root / tool.BOOTSTRAP).write_text(bootstrap)
            urls = []

            def get(url):
                urls.append(url)
                return sums
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                status = tool.main(root, get)
            return status, stderr.getvalue(), urls

    def test_the_repositorys_pins_are_well_formed(self):
        version, digest = tool.pins(ROOT)
        self.assertRegex(version, r'^v[0-9]+\.[0-9]+\.[0-9]+$')
        self.assertRegex(digest, r'^[0-9a-f]{64}$')

    def test_compares_the_pin_with_the_release_checksum_list(self):
        pinned = f"NVIDIA_TOOLKIT_VERSION='v1.20.3'\nNVIDIA_TOOLKIT_SHA256='{DIGEST}'\n"
        status, stderr, urls = self.check(pinned)
        self.assertEqual(status, 0, stderr)
        self.assertEqual(urls, ['https://github.com/NVIDIA/nvidia-container-toolkit/releases/download/v1.20.3/'
                                'nvidia-container-toolkit_1.20.3_checksums.txt'])
        # A version bump that keeps the old SHA-256.
        status, stderr, _ = self.check(pinned.replace('v1.20.3', 'v1.20.4'),
                                       SUMS.replace('1.20.3', '1.20.4').replace(DIGEST, 'a' * 64))
        self.assertEqual(status, 1)
        self.assertIn(f'NVIDIA_TOOLKIT_SHA256 is not the SHA-256 that NVIDIA lists for '
                      f'nvidia-container-toolkit_1.20.4_deb_amd64.tar.gz ({"a" * 64})', stderr)

    def test_a_check_that_cannot_run_is_not_a_pass(self):
        pinned = f"NVIDIA_TOOLKIT_VERSION='v1.20.3'\nNVIDIA_TOOLKIT_SHA256='{DIGEST}'\n"
        for bootstrap, sums in ((pinned, ''), (pinned, SUMS + SUMS), (pinned, 'not a checksum list'),
                                ('', SUMS), (pinned + pinned, SUMS), (pinned.replace(DIGEST, 'short'), SUMS)):
            with self.subTest(bootstrap=bootstrap, sums=sums):
                status, stderr, _ = self.check(bootstrap, sums)
                self.assertEqual(status, 2)
                self.assertIn('nvidia-toolkit-pin:', stderr)


if __name__ == '__main__':
    unittest.main()
