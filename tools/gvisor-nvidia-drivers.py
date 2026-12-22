#!/usr/bin/env python3
"""Write the NVIDIA drivers that the pinned gVisor release supports.

gVisor's nvproxy, which gives sandboxes GPU access, accepts only an exact list
of NVIDIA driver versions, and the list changes between releases. This reads
GVISOR_VERSION from runtime/bootstrap-livepeer.sh, downloads that release's
x86_64 archive, checks it against the release's SHA512SUMS as the installer
does, and records `runsc nvproxy list-supported-drivers` in
runtime/gvisor/nvidia-drivers.json with the archive's SHA-512. Control Center
compares machines' drivers with the list.

Run it after changing GVISOR_VERSION. --check compares instead of writing, and
also refuses an archive whose SHA-512 differs from the one recorded for the
same release. It exits 1 when the file is not what the pinned release prints
and 2 when the check could not run. Needs Python 3.12+ on Linux x86_64.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
import time
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
BOOTSTRAP = 'runtime/bootstrap-livepeer.sh'
OUTPUT = 'runtime/gvisor/nvidia-drivers.json'
ASSET = 'gvisor-x86_64.tar.bz2'
RELEASES = 'https://github.com/google/gvisor/releases/download'
# Two or three parts, as runsc parses them and runtime/gvisor accepts.
DRIVER = re.compile(r'^[0-9]{1,4}(\.[0-9]{1,4}){1,2}$')
SHA512 = re.compile(r'^[0-9a-f]{128}$')


class CheckError(Exception):
    pass


def pinned_version(root):
    """The gVisor release that the installer pins."""
    found = re.findall(r"^GVISOR_VERSION='([^']+)'$", (root / BOOTSTRAP).read_text(), re.MULTILINE)
    if len(found) != 1 or not re.fullmatch(r'release-[0-9]{8}\.[0-9]+', found[0]):
        raise CheckError(f'{BOOTSTRAP}: expected one GVISOR_VERSION release, found {found}')
    return found[0]


def render(version, sha512, drivers):
    """The file's contents for a release, its archive's SHA-512 and runsc's driver list."""
    if not drivers or any(not DRIVER.match(d) for d in drivers):
        raise CheckError(f'runsc printed an unexpected driver list: {drivers[:5]}')
    key = lambda d: tuple(int(p) for p in d.split('.'))
    return json.dumps({'gvisor': version, 'archive_sha512': sha512,
                       'nvidia_drivers': sorted(set(drivers), key=key)}, indent=2) + '\n'


def fetch(url, limit, attempts=3):
    """GET a URL of at most limit bytes, retrying failures."""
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
    return body


def expected_sha512(sums):
    """The SHA-512 that SHA512SUMS lists for ASSET, which it must list once."""
    found = [digest for digest, _, name in (line.partition('  ') for line in sums.splitlines()) if name == ASSET]
    if len(found) != 1 or not SHA512.match(found[0]):
        raise CheckError(f'SHA512SUMS lists {len(found)} entries for {ASSET}, not one well-formed entry')
    return found[0]


def supported_drivers(version, pinned=''):
    """Download the release's archive, verify it and list its supported drivers.
    Returns the archive's SHA-512 and the drivers. A pinned SHA-512 must match."""
    release = f'{RELEASES}/{version}'
    digest = expected_sha512(fetch(f'{release}/SHA512SUMS', 1 << 16).decode('ascii'))
    if pinned and digest != pinned:
        raise CheckError(f'{ASSET} for {version} changed since {OUTPUT} was written: SHA512SUMS lists {digest}')
    archive = fetch(f'{release}/{ASSET}', 1 << 28)
    if hashlib.sha512(archive).hexdigest() != digest:
        raise CheckError(f'{ASSET} does not match the release SHA512SUMS')
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / ASSET
        path.write_bytes(archive)
        tree = Path(directory) / 'gvisor'
        # runsc runs this command in a sidecar from the same archive, so
        # extract it whole, as the installer does.
        with tarfile.open(path, 'r:bz2') as tar:
            tar.extractall(tree, filter='data')
        runsc = tree / 'runsc'
        if not runsc.is_file():
            raise CheckError(f'{ASSET} has no runsc')
        run = subprocess.run([str(runsc), 'nvproxy', 'list-supported-drivers'],
                             capture_output=True, text=True, timeout=60)
        if run.returncode != 0:
            raise CheckError(f'runsc exited {run.returncode}: {run.stderr.strip()[:2000]}')
    return digest, run.stdout.split()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--check', action='store_true', help='compare instead of writing')
    args = parser.parse_args(argv)
    output = ROOT / OUTPUT
    try:
        version = pinned_version(ROOT)
        pinned = ''
        if args.check and output.exists():
            recorded = json.loads(output.read_text())
            if recorded.get('gvisor') == version:
                pinned = recorded.get('archive_sha512', '')
        text = render(version, *supported_drivers(version, pinned))
    except Exception as e:  # anything else means the check could not run
        print(f'gvisor-nvidia-drivers: {type(e).__name__}: {e}', file=sys.stderr)
        return 2
    if args.check:
        if not output.exists() or output.read_text() != text:
            print(f'{OUTPUT} is not what gVisor {version} supports; run tools/gvisor-nvidia-drivers.py',
                  file=sys.stderr)
            return 1
        return 0
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(text)
    print(f'{OUTPUT}: gVisor {version}, {len(json.loads(text)["nvidia_drivers"])} drivers')
    return 0


if __name__ == '__main__':
    sys.exit(main())
