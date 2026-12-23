#!/usr/bin/env python3
"""Check that NVIDIA_TOOLKIT_SHA256 belongs to NVIDIA_TOOLKIT_VERSION.

GPU machines install nvidia-cdi-hook from NVIDIA's container toolkit release
that runtime/bootstrap-livepeer.sh pins, and refuse an archive whose SHA-256 is
not NVIDIA_TOOLKIT_SHA256. A version bump that leaves the old SHA-256 would
fail every GPU install and host update, so this compares the pin with the
checksum list the release publishes. It exits 1 when they differ and 2 when the
check could not run.
"""
from pathlib import Path
import re
import sys
import time
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
BOOTSTRAP = 'runtime/bootstrap-livepeer.sh'
RELEASES = 'https://github.com/NVIDIA/nvidia-container-toolkit/releases/download'


class CheckError(Exception):
    pass


def pins(root):
    """The pinned toolkit version and archive SHA-256."""
    text = (root / BOOTSTRAP).read_text()
    found = {name: re.findall(rf"^{name}='([^']+)'$", text, re.MULTILINE)
             for name in ('NVIDIA_TOOLKIT_VERSION', 'NVIDIA_TOOLKIT_SHA256')}
    version, digest = found['NVIDIA_TOOLKIT_VERSION'], found['NVIDIA_TOOLKIT_SHA256']
    if len(version) != 1 or not re.fullmatch(r'v[0-9]+\.[0-9]+\.[0-9]+', version[0]):
        raise CheckError(f'{BOOTSTRAP}: expected one NVIDIA_TOOLKIT_VERSION, found {version}')
    if len(digest) != 1 or not re.fullmatch(r'[0-9a-f]{64}', digest[0]):
        raise CheckError(f'{BOOTSTRAP}: expected one NVIDIA_TOOLKIT_SHA256, found {digest}')
    return version[0], digest[0]


def archive(version):
    """The archive the installer downloads for a version."""
    return f'nvidia-container-toolkit_{version[1:]}_deb_amd64.tar.gz'


def listed(sums, version):
    """The SHA-256 that the release's checksum list gives the archive. The list
    names it under a directory, such as release-v1.20.3-stable/."""
    name = archive(version)
    found = [digest for digest, _, path in (line.partition('  ') for line in sums.splitlines())
             if path == name or path.endswith('/' + name)]
    if len(found) != 1 or not re.fullmatch(r'[0-9a-f]{64}', found[0]):
        raise CheckError(f'the checksum list has {len(found)} entries for {name}, not one well-formed entry')
    return found[0]


def fetch(url, limit=65536, attempts=3):
    """GET a small file, retrying failures."""
    for attempt in range(attempts):
        try:
            with urlopen(Request(url, headers={'User-Agent': 'control-center-tools'}), timeout=60) as response:
                body = response.read(limit + 1)
            break
        except OSError as e:
            if attempt == attempts - 1:
                raise CheckError(f'{url}: {e}') from e
            time.sleep(5 * (attempt + 1))
    if len(body) > limit:
        raise CheckError(f'{url}: larger than {limit} bytes')
    return body.decode()


def main(root=ROOT, get=fetch):
    try:
        version, pinned = pins(root)
        sums = get(f'{RELEASES}/{version}/nvidia-container-toolkit_{version[1:]}_checksums.txt')
        expected = listed(sums, version)
    except Exception as e:  # anything else means the check could not run
        print(f'nvidia-toolkit-pin: {type(e).__name__}: {e}', file=sys.stderr)
        return 2
    if pinned != expected:
        print(f'NVIDIA_TOOLKIT_SHA256 is not the SHA-256 that NVIDIA lists for {archive(version)} '
              f'({expected}); set it with NVIDIA_TOOLKIT_VERSION', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
