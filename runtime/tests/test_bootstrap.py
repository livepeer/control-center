"""Host-safe tests; PyYAML and kubectl enable optional manifest validation."""
import contextlib
import gzip
import hashlib
import http.server
import io
import json
import os
from pathlib import Path
import re
import shutil
import signal
import ssl
import subprocess
import tarfile
import tempfile
import textwrap
import threading
import time
import sys
import unittest
from unittest import mock
import urllib.error
import urllib.request

SCRIPT = Path(__file__).resolve().parents[1] / 'bootstrap-livepeer.sh'
PROJECT = SCRIPT.parent
try:
    import yaml
except ImportError:
    yaml = None


@contextlib.contextmanager
def serve(handler):
    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f'http://127.0.0.1:{server.server_port}'
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def archive_bytes(entries):
    raw = io.BytesIO()
    with gzip.GzipFile(fileobj=raw, mode='wb', filename='', mtime=0) as compressed:
        with tarfile.open(fileobj=compressed, mode='w', format=tarfile.USTAR_FORMAT) as archive:
            for name, kind, data in entries:
                entry = tarfile.TarInfo(name)
                entry.type, entry.size, entry.mode = kind, len(data), 0o644
                entry.linkname = '/etc/passwd' if kind in (tarfile.SYMTYPE, tarfile.LNKTYPE) else ''
                archive.addfile(entry, io.BytesIO(data))
    return raw.getvalue()


def bundle(content=b'resources: []\n'):
    return archive_bytes([('kustomization.yaml', tarfile.REGTYPE, content)])


class TempTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.env = os.environ.copy()
        if sys.platform == 'darwin':
            self.env.update(BASH_ENV=str(Path(__file__).with_name('macos-bootstrap.sh').resolve()),
                            BOOTSTRAP_TEST_PYTHON=sys.executable)
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)


class SoftwareRecordingTests(TempTest):
    def test_startup_records_installed_binaries_and_partial_failure(self):
        for name in ['bin', 'lib', 'volumes/installed-software']:
            (self.root / name).mkdir(parents=True, exist_ok=True)
        helper = self.root / 'lib/recovery.sh'
        helper.write_text('atomic_write() { cat > "$1"; chmod "${2:-0600}" "$1"; }\n')
        for name, output in [('k3s', 'k3s version v1.38.0+k3s1 (test)'), ('runsc', 'runsc version release-observed'), ('flux', 'flux: v2.7.0')]:
            binary = self.root / 'bin' / name
            binary.write_text(f'#!/bin/sh\necho "{output}"\n')
            binary.chmod(0o755)
        startup = self.root / 'bash-env'
        startup.write_text('timeout() { shift; "$@"; }\n')
        release = 'a' * 64
        receipt = self.root / 'volumes/installed-software/host-release.json'
        receipt.write_text(json.dumps({'release': release, 'recorded_at': '2026-12-01T00:00:00Z'}))
        def record():
            result = subprocess.run(['bash', str(PROJECT / 'lib/record-version.sh'), str(self.root / 'bin/k3s'), str(self.root / 'k3s-version'), str(helper), str(self.root)],
                                    env={**os.environ, 'BASH_ENV': str(startup)}, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            return json.loads((self.root / 'volumes/installed-software/software.json').read_text())
        observed = record()
        self.assertEqual((self.root / 'k3s-version').read_text().strip(), 'v1.38.0+k3s1')
        self.assertEqual(observed['flux_cli'], 'v2.7.0')
        self.assertEqual(observed['gvisor'], 'release-observed')
        (self.root / 'bin/flux').write_text('#!/bin/sh\nexit 1\n')
        missing = record()
        self.assertEqual(missing['flux_cli'], '')
        self.assertEqual(json.loads(receipt.read_text())['release'], release)


class ShellTests(TempTest):
    def test_managed_kubeconfig_compatibility_directory(self):
        install = self.root.resolve() / 'install'
        target = install / 'config/kubeconfig.yaml'
        target.parent.mkdir(parents=True)
        target.write_text('managed kubeconfig')
        directory = self.root / 'compatibility'
        directory.mkdir()
        link = directory / 'k3s.yaml'
        link.symlink_to(target)
        def accepted(path=directory):
            return self.shell('INSTALL_DIR="$1"; managed_kubeconfig_directory "$2"', str(install), str(path)).returncode == 0
        self.assertTrue(accepted())
        extra = directory / 'foreign-state'
        extra.write_text('foreign')
        self.assertFalse(accepted())
        extra.unlink()
        link.unlink()
        link.symlink_to(self.root / 'foreign-kubeconfig')
        self.assertFalse(accepted())
        link.unlink()
        link.write_text(str(target))
        self.assertFalse(accepted())
        link.unlink()
        link.symlink_to(target)
        alias = self.root / 'alias'
        alias.symlink_to(directory)
        self.assertFalse(accepted(alias))

    def test_resume_accepts_only_the_managed_kernel_flannel_socket(self):
        setup = """MANAGED=$1
systemctl() { [[ $2 == --quiet && $3 == livepeer-k3s.service && $ACTIVE == 1 ]]; }
ip() { printf 'vxlan id 1 local 10.204.0.3 dstport %s nolearning\\n' "$PORT"; }
ss() { printf 'udp UNCONN 0 0 0.0.0.0:8472 0.0.0.0:* %s\\n' "$PROCESS"; }
owned_pid() { return 1; }
ACTIVE=$2; PORT=$3; PROCESS=$4
check_ports
"""
        for managed, active, port, process, expected in [
            ('1', '1', '8472', '', 0),
            ('0', '1', '8472', '', 1),
            ('1', '0', '8472', '', 1),
            ('1', '1', '8473', '', 1),
            ('1', '1', '8472', 'users:((foreign,pid=123,fd=4))', 1),
        ]:
            result = self.shell(setup, managed, active, port, process)
            self.assertEqual(result.returncode, expected, result.stderr)

    def test_resume_rejects_cluster_state_in_default_extraction_cache(self):
        directory = self.root / 'cache'
        directory.mkdir()
        (directory / 'data').mkdir()
        def accepted():
            return self.shell('managed_k3s_cache_directory "$1"', str(directory)).returncode == 0
        self.assertTrue(accepted())
        for name in ('agent', 'server'):
            extra = directory / name
            extra.mkdir()
            self.assertFalse(accepted())
            extra.rmdir()
        (directory / 'data').rmdir()
        (directory / 'data').symlink_to(self.root)
        self.assertFalse(accepted())

    def test_stopped_cluster_repair_recognizes_only_committed_flannel_state(self):
        target = self.root / 'stopped'
        for directory in ('state', 'config', 'systemd', 'k3s/server'):
            (target / directory).mkdir(parents=True, exist_ok=True)
        (target / 'state/install-dir').write_text(str(target) + '\n')
        k3s_version = self.pinned('K3S_VERSION') + '\n'
        (target / 'state/k3s-version').write_text(k3s_version)
        generated = target / 'config/k3s.yaml'
        generated.write_text('data-dir: ' + str(target / 'k3s') + '\n')
        (target / 'state/host-config.sha256').write_text(
            hashlib.sha256(generated.read_bytes()).hexdigest() + '  ' + str(generated) + '\n')
        def accepted():
            return self.shell('''INSTALL_DIR="$1"; MANAGED=1
systemctl() { return 1; }
ip() { printf 'vxlan id 1 local 10.204.0.3 dstport 8472 nolearning\\n'; }
ss() { printf 'udp UNCONN 0 0 0.0.0.0:8472 0.0.0.0:*\\n'; }
check_ports
''', str(target)).returncode == 0
        self.assertTrue(accepted())
        # Operator edits, missing release identity, or an uncommitted root do
        # not provide ownership evidence for an otherwise identical socket.
        original = generated.read_bytes()
        generated.write_text('operator configuration')
        self.assertFalse(accepted())
        generated.write_bytes(original)
        (target / 'state/k3s-version').write_text('unknown\n')
        self.assertFalse(accepted())
        (target / 'state/k3s-version').unlink()
        self.assertFalse(accepted())
        (target / 'state/k3s-version').write_text(k3s_version)
        (target / 'state/install-dir').unlink()
        self.assertFalse(accepted())

    def shell(self, commands, *args):
        # Any accidental host Python invocation fails, even on developer machines.
        setup = '''source "$1"; shift
python() { echo 'host Python is forbidden' >&2; exit 199; }
python3() { echo 'host Python is forbidden' >&2; exit 199; }
ENROLLMENT_TOKEN='header.payload.signature'
SECRET_PUBLIC=public-key-fixture
prepare_secrets_enrollment() { :; }
registration_key_proof() { cat >/dev/null; printf registration-proof-fixture; }
read_machine_id() { printf '%s\\n' machine-id-fixture; }
LIVEPEER_API_URL='http://api.example'
LIVEPEER_ALLOW_DEVELOPMENT_HTTP=1
RUNTIME_IMAGE=registry.invalid/runtime@sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd
LIVEPEER_RUNTIME_IMAGE=$RUNTIME_IMAGE
curl() {
  printf '{"node_id":"aaaaaaaaaaaaaaaaaaaaaaaaaa","token":"%s","config_url":"%s","credential_version":1}' "${MOCK_SERVICE_TOKEN:-$(printf 'b%.0s' {1..64})}" "${MOCK_CONFIG_URL:-$LIVEPEER_API_URL/v1/nodes/aaaaaaaaaaaaaaaaaaaaaaaaaa/config}"
  printf '\\n200'
}
'''
        return subprocess.run(['bash', '-c', setup + commands, 'test', str(SCRIPT), *args],
                              env=self.env, text=True, capture_output=True)

    def test_help_and_invalid_arguments(self):
        result = self.shell('usage')
        self.assertEqual(result.returncode, 0)
        self.assertIn('--check-only', result.stdout)
        self.assertNotIn('Python', result.stdout)
        for args in (['--install-dir'], ['--unknown'], ['--install-dir', '/'],
                     ['--install-dir', 'relative'], ['--install-dir', '/opt/a b'],
                     ['--install-dir', '/opt/../livepeer']):
            result = self.shell('parse_args "$@"', *args)
            self.assertNotEqual(result.returncode, 0, args)

    def test_check_only_never_authenticates_or_installs(self):
        result = self.shell('''
preflight() { echo eligibility; }
authenticate_node() { echo authenticated; exit 88; }
prepare_installation() { exit 89; }
main --check-only --install-dir "$1"
''', str(self.root / 'not-created'))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), 'eligibility')
        self.assertFalse((self.root / 'not-created').exists())

    def test_preflight_failure_stops_before_authentication(self):
        result = self.shell('''
preflight() { echo rejected; return 42; }
authenticate_node() { echo authenticated; }
main --install-dir "$1"
''', str(self.root / 'not-created'))
        self.assertEqual(result.returncode, 42)
        self.assertNotIn('authenticated', result.stdout)
        self.assertFalse((self.root / 'not-created').exists())

    def test_status_does_not_enroll_or_install(self):
        result = self.shell('''
show_status() { echo status; }
preflight() { exit 88; }
authenticate_node() { exit 89; }
main --status --install-dir "$1"
''', str(self.root / 'not-created'))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), 'status')
        self.assertFalse((self.root / 'not-created').exists())

    def test_main_rejects_transition_target_before_creating_identity(self):
        for mode in ('--refresh-credentials','--reenroll'):
            target=self.root/mode.removeprefix('--')
            result=self.shell('''preflight() { :; }
lock_installation() { :; }
check_existing_installation() { :; }
main "$2" --install-dir "$1"
''',str(target),mode)
            self.assertNotEqual(result.returncode,0)
            self.assertIn('initialized installation',result.stderr)
            self.assertFalse(target.exists())

    def test_main_stage_order_without_host_mutation(self):
        result = self.shell('''
preflight() { echo eligibility; }
authenticate_node() { echo authentication; }
lock_installation() { echo lock; }
check_existing_installation() { echo recheck; }
prepare_installation() { echo prepare; mkdir -p "$INSTALL_DIR/logs" "$INSTALL_DIR/state"; }
install_components() { echo install; }
stage_manifests() { echo manifests; }
write_host_configuration() { echo host; }
bootstrap_cluster() { echo cluster; }
smoke_test() { echo smoke; }
record_host_features() { echo features; }
gpu_smoke_test() { echo gpu-smoke; }
main --install-dir "$1"
''', str(self.root / 'installation'))
        self.assertEqual(result.returncode, 0, result.stderr)
        # The GPU smoke test needs what Control Center delivers for the gpu feature.
        self.assertEqual(result.stdout.splitlines()[:12],
                         ['eligibility', 'lock', 'recheck', 'authentication', 'prepare', 'install',
                          'manifests', 'host', 'cluster', 'smoke', 'features', 'gpu-smoke'])

    def test_host_features_are_recorded_for_control_center_gating(self):
        target = self.root / 'volumes/installed-software'
        target.mkdir(parents=True)
        result = self.shell('INSTALL_DIR="$1"; record_host_features', str(self.root))
        self.assertEqual(result.returncode, 0, result.stderr)
        path = target / 'host-features.json'
        record = json.loads(path.read_text())
        self.assertEqual(record['features'], {'telemetry': 1})
        self.assertRegex(record['recorded_at'], r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$')
        self.assertEqual(path.stat().st_mode & 0o777, 0o644)

    def test_checksums_and_supported_versions(self):
        (self.root / 'binary').write_bytes(b'corrupt')
        (self.root / 'SHA256SUMS').write_text('0' * 64 + '  binary\n')
        result = self.shell('verify_sum 256 "$1/SHA256SUMS" binary "$1"', str(self.root))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('checksum failed', result.stderr)
        for version, good in [('v1.37.4+k3s1', True), ('v1.37.10+k3s1', True),
                              ('v1.38.0+k3s1', True), ('v1.37.4+k3s10', True),
                              ('v1.37.3+k3s10', False), ('v1.36.9+k3s1', False), ('unknown', False)]:
            result = self.shell('version_at_least "$1" "$K3S_VERSION"', version)
            self.assertEqual(result.returncode == 0, good, version)

    def test_enrollment_and_prepare_preserve_secrets_without_python(self):
        target = self.root / 'installation'
        enroll = '''INSTALL_DIR="$1"; chown() { :; }
authenticate_node; prepare_installation
'''
        result = self.shell(enroll, str(target))
        self.assertEqual(result.returncode, 0, result.stderr)
        (target / 'credentials/runner-bootstrap.secret').write_text('preserved-runner-secret')
        saved = {p: (p.read_bytes(), p.stat().st_ino, p.stat().st_mtime_ns)
                 for p in (target / 'credentials').iterdir()}
        result = self.shell(enroll, str(target))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertRegex((target / 'credentials/node-id').read_text(), r'^[a-z2-7]{26}$')
        self.assertRegex((target / 'credentials/service-token').read_text(), r'^[a-f0-9]{64}$')
        for path, original in saved.items():
            self.assertEqual((path.read_bytes(), path.stat().st_ino, path.stat().st_mtime_ns), original)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertEqual((target / 'k3s').stat().st_mode & 0o777, 0o700)
        self.assertEqual((target / 'state/install-dir').read_text().strip(), str(target))
        token = target / 'credentials/service-token'
        token.write_bytes(b'')
        result = self.shell('INSTALL_DIR="$1"; authenticate_node', str(target))
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(token.read_bytes(), b'')
        token.unlink()
        result = self.shell('INSTALL_DIR="$1"; authenticate_node', str(target))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('restore', result.stderr)

    def test_interrupted_enrollment_reuses_saved_credentials_without_jwt(self):
        for keep_runner in (False, True):
            target = self.root / ('saved-runner' if keep_runner else 'no-runner')
            result = self.shell('''INSTALL_DIR="$1"
chown() { :; }
authenticate_node
prepare_installation
''', str(target))
            self.assertEqual(result.returncode, 0, result.stderr)
            credentials = target / 'credentials'
            saved = {name: (credentials / name).read_bytes() for name in ('node-id', 'service-token', 'config-url')}
            runner = (credentials / 'runner-bootstrap.secret').read_bytes()
            (target / 'state/enrolled').unlink()
            if not keep_runner:
                (credentials / 'runner-bootstrap.secret').unlink()
            result = self.shell('''INSTALL_DIR="$1"
ENROLLMENT_TOKEN=''
unset LIVEPEER_API_URL
curl() { exit 91; }
chown() { :; }
authenticate_node
prepare_installation
''', str(target))
            self.assertEqual(result.returncode, 0, result.stderr)
            for name, value in saved.items():
                self.assertEqual((credentials / name).read_bytes(), value)
            self.assertTrue((target / 'state/enrolled').exists())
            self.assertTrue((credentials / 'runner-bootstrap.secret').stat().st_size)
            if keep_runner:
                self.assertEqual((credentials / 'runner-bootstrap.secret').read_bytes(), runner)

    def test_transport_mismatch_fails_before_preparing_secrets(self):
        for state in ('new', 'saved'):
            result = self.shell('''INSTALL_DIR="$1"
chown() { :; }
LIVEPEER_API_URL=https://api.example
if [[ "$2" == saved ]]; then
  LIVEPEER_ALLOW_DEVELOPMENT_HTTP=0
  authenticate_node
  prepare_installation
  LIVEPEER_ALLOW_DEVELOPMENT_HTTP=1
  LIVEPEER_API_URL=http://api.example
fi
preflight() { :; }
lock_installation() { :; }
check_existing_installation() { :; }
prepare_secrets_enrollment() { exit 99; }
main --install-dir "$1"
''', str(self.root / state), state)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn('scheme does not match', result.stderr)

    def test_loopback_config_is_rejected_before_installation(self):
        for host in ('localhost', 'LOCALHOST', 'localhost.', '127.0.0.1', '127.42.0.1'):
            result = self.shell('''INSTALL_DIR="$1"
LIVEPEER_API_URL="$2"
authenticate_node
''', str(self.root / 'new'), 'http://' + host + ':41932')
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('loopback', result.stderr)
            self.assertFalse((self.root / 'new').exists())

    def test_fresh_enrollment_requires_token_and_valid_api(self):
        for setup, message in [("ENROLLMENT_TOKEN=''", 'LIVEPEER_ENROLLMENT_TOKEN'),
                               ("LIVEPEER_API_URL='file:///invalid'", 'LIVEPEER_API_URL'),
                               ('read_machine_id() { return 1; }', '/etc/machine-id must be initialized')]:
            result = self.shell('INSTALL_DIR="$1"; ' + setup + '; authenticate_node', str(self.root / 'new'))
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(message, result.stderr)
            self.assertFalse((self.root / 'new').exists())

    def test_api_defaults_and_image_precedence(self):
        result = self.shell('unset LIVEPEER_API_URL; api_url')
        self.assertEqual(result.stdout, 'https://controlcenter-api.livepeer.live')
        result = self.shell('LIVEPEER_API_URL=https://custom.example/api/; api_url')
        self.assertEqual(result.stdout, 'https://custom.example/api')
        release = self.root / 'release'
        release.mkdir()
        default = 'registry.example/default@sha256:' + 'a' * 64
        saved = 'registry.example/saved@sha256:' + 'b' * 64
        override = 'registry.example/override@sha256:' + 'c' * 64
        (release / 'release-runtime-image').write_text(default + '\n')
        install = self.root / 'install'
        (install / 'state').mkdir(parents=True)
        setup = 'INSTALL_DIR="$1"; SCRIPT_DIR="$2"; unset LIVEPEER_RUNTIME_IMAGE; '
        def selected(extra=''):
            return self.shell(setup + extra + '; runtime_image; printf "%s" "$RUNTIME_IMAGE"', str(install), str(release))
        result = selected(':')
        self.assertEqual(result.stdout, default, result.stderr)
        self.assertNotIn('Keeping the saved Runtime image', result.stderr)
        (install / 'state/runtime-image').write_text(saved + '\n')
        result = selected(':')
        self.assertEqual(result.stdout, saved)
        # Reruns keep the saved image but say how to adopt the release's.
        self.assertIn('Keeping the saved Runtime image ' + saved, result.stderr)
        self.assertIn('ships ' + default, result.stderr)
        self.assertIn('--upgrade-runtime', result.stderr)
        self.assertEqual(selected('UPGRADE_RUNTIME=1').stdout, default)
        self.assertEqual(selected('LIVEPEER_RUNTIME_IMAGE=' + override).stdout, override)
        self.assertEqual(selected('UPGRADE_RUNTIME=1 LIVEPEER_RUNTIME_IMAGE=' + override).stdout, override)
        for value in ('', 'registry.example/runtime:latest'):
            self.assertNotEqual(selected('LIVEPEER_RUNTIME_IMAGE=' + value).returncode, 0)
        (release / 'release-runtime-image').unlink()
        result = selected('UPGRADE_RUNTIME=1')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('--upgrade-runtime requires', result.stderr)
        self.assertNotIn('Keeping the saved', selected(':').stderr)
        (install / 'state/runtime-image').write_text('invalid-saved-image\n')
        self.assertNotEqual(selected(':').returncode, 0)

    def test_upgrade_runtime_flag_is_parsed_and_documented(self):
        result = self.shell('parse_args --upgrade-runtime; printf "%s" "$UPGRADE_RUNTIME"')
        self.assertEqual(result.stdout, '1', result.stderr)
        result = self.shell('parse_args; printf "%s" "$UPGRADE_RUNTIME"')
        self.assertEqual(result.stdout, '0', result.stderr)
        help_text = subprocess.run(['bash', str(SCRIPT), '--help'], text=True, capture_output=True).stdout
        self.assertIn('--upgrade-runtime', help_text)

    def test_direct_entry_consumes_environment_before_helpers_even_with_export_and_trace(self):
        for options in ([], ['-a'], ['-x'], ['-ax']):
            result = subprocess.run(['bash', *options, '-c', '''source "$1"
[[ $ENROLLMENT_TOKEN == header.payload.signature ]]
python3 -c 'import os; assert "LIVEPEER_ENROLLMENT_TOKEN" not in os.environ; assert "ENROLLMENT_TOKEN" not in os.environ'
''', 'fixture', str(SCRIPT)], env={**os.environ, 'LIVEPEER_ENROLLMENT_TOKEN': 'header.payload.signature',
                                 'ENROLLMENT_TOKEN': 'header.payload.signature'}, text=True, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn('header.payload.signature', result.stdout + result.stderr)
        result = subprocess.run(['bash', str(SCRIPT), '--token', 'header.payload.signature'],
                                text=True, capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn('header.payload.signature', result.stdout + result.stderr)

    def test_failed_or_malformed_registration_never_writes_credentials(self):
        cases = [
            ("curl() { return 22; }", 'registration request failed'),
            ("curl() { printf '{}\\n200'; }", 'invalid enrollment response: node_id'),
            ("curl() { printf 'not-json\\n200'; }", 'invalid enrollment response: node_id'),
            ("MOCK_SERVICE_TOKEN=bad", 'invalid enrollment credentials'),
            ("MOCK_CONFIG_URL=http://other.example/v1/nodes/aaaaaaaaaaaaaaaaaaaaaaaaaa/config", 'invalid configuration URL'),
        ]
        for setup, expected in cases:
            result = self.shell('INSTALL_DIR="$1"; ' + setup + '; authenticate_node', str(self.root / 'new'))
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(expected, result.stderr)
            self.assertFalse((self.root / 'new').exists())
            self.assertNotIn('header.payload.signature', result.stderr)

    @staticmethod
    def pinned(name):
        # The one line that tools/upstream-check.py reads a pin from, as it reads it.
        found = re.findall(rf"^{name}='([^']*)'(?:[ \t]+#.*)?$", SCRIPT.read_text(), re.M)
        if len(found) != 1:
            raise AssertionError(f'{name}: expected one line, found {found}')
        return found[0]

    def test_pins_are_the_lines_that_upstream_check_reads(self):
        # Setting a pin again, as FLUX_COMPONENTS+=',helm-controller' would,
        # installs what tools/upstream-check.py does not check.
        names = ('K3S_VERSION', 'FLUX_VERSION', 'FLUX_COMPONENTS', 'GVISOR_VERSION',
                 'NVIDIA_TOOLKIT_VERSION', 'NVIDIA_TOOLKIT_SHA256')
        result = self.shell("printf '%s\\n' " + ' '.join(f'"${name}"' for name in names))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines(), [self.pinned(name) for name in names])

    def test_flux_installs_exactly_the_listed_components(self):
        # tools/upstream-check.py checks the controllers in FLUX_COMPONENTS for
        # advisories. Any other flag, such as --components-extra, --manifests or
        # --registry, or another value set on the way, could install something
        # that it does not read.
        (self.root / 'bin').mkdir()
        (self.root / 'manifests/flux').mkdir(parents=True)
        flux = self.root / 'bin/flux'
        flux.write_text('#!/usr/bin/env bash\nprintf \'%s\\0\' "$@" > "${0%/bin/flux}/flux-arguments"\necho \'kind: List\'\n')
        flux.chmod(0o755)
        result = self.shell('INSTALL_DIR="$1"\nkube() { :; }\napply_flux\n', str(self.root))
        self.assertEqual(result.returncode, 0, result.stderr)
        components = self.pinned('FLUX_COMPONENTS')
        self.assertRegex(components, r'^[a-z-]+(,[a-z-]+)*$')
        self.assertEqual((self.root / 'flux-arguments').read_text().split('\0'),
                         ['install', '--version', self.pinned('FLUX_VERSION'), '--components', components, '--export', ''])
        self.assertEqual((self.root / 'manifests/flux/flux.yaml').read_text(), 'kind: List\n')


class EnrollmentHTTPTests(TempTest):
    shell = ShellTests.shell

    def test_callback_sends_identity_and_consumes_credentials_without_logging(self):
        received = {}
        class Registration(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass
            def do_POST(self):
                received['path'] = self.path
                received['authorization'] = self.headers.get('Authorization')
                received['body'] = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
                response = {'node_id': 'a' * 26, 'token': 'c' * 64,
                            'config_url': 'http://api.example/v1/nodes/' + 'a' * 26 + '/config',
                            'credential_version': 1}
                self.send_response(200)
                self.end_headers()
                self.wfile.write(json.dumps(response).encode())
        url = self.stack.enter_context(serve(Registration))
        result = self.shell('''INSTALL_DIR="$1"
fixture_url="$2"
curl() { command curl --noproxy '*' --connect-to "api.example:80:${fixture_url#http://}" "$@"; }
chown() { :; }
authenticate_node
prepare_installation
''', str(self.root / 'install'), url)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(received['path'], '/v1/nodes/register')
        self.assertEqual(received['authorization'], 'Bearer header.payload.signature')
        self.assertEqual(received['body']['install_dir'], str(self.root / 'install'))
        self.assertEqual(received['body']['fingerprint'], hashlib.sha256(b'machine-id-fixture').hexdigest())
        self.assertEqual((self.root / 'install/credentials/service-token').read_text(), 'c' * 64)
        self.assertNotIn('c' * 64, result.stdout + result.stderr)
        self.assertNotIn('header.payload.signature', result.stdout + result.stderr)

    def test_registration_errors_distinguish_credentials_from_conflicts(self):
        for status, expected in [(401, 'refresh the enrollment token'), (409, 'already registered'), (503, 'HTTP 200')]:
            class Rejection(http.server.BaseHTTPRequestHandler):
                def log_message(self, *args):
                    pass
                def do_POST(self):
                    self.send_response(status)
                    self.end_headers()
                    self.wfile.write(b'private-error-body')
            with serve(Rejection) as url:
                result = self.shell('''INSTALL_DIR="$1"
LIVEPEER_API_URL="$2"
curl() { command curl "$@"; }
authenticate_node
''', str(self.root / 'new'), url)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(expected, result.stderr)
            self.assertNotIn('private-error-body', result.stdout + result.stderr)
            self.assertFalse((self.root / 'new').exists())

    def test_redirect_never_receives_the_bearer_token(self):
        forwarded = []
        class Sink(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass
            def do_POST(self):
                forwarded.append(self.headers.get('Authorization'))
                self.send_response(200)
                self.end_headers()
        destination = self.stack.enter_context(serve(Sink))
        class Redirect(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass
            def do_POST(self):
                metadata = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
                node_id = 'a' * 26
                self.send_response(307)
                self.send_header('Location', destination + '/capture')
                self.end_headers()
                # A redirect body may resemble success; status is authoritative.
                self.wfile.write(json.dumps({'node_id': node_id, 'token': 'c' * 64,
                                            'config_url': 'https://api.example/config'}).encode())
        source = self.stack.enter_context(serve(Redirect))
        result = self.shell('''INSTALL_DIR="$1"
LIVEPEER_API_URL="$2"
curl() { command curl "$@"; }
authenticate_node
''', str(self.root / 'new'), source)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(forwarded, [])
        self.assertFalse((self.root / 'new').exists())


class EligibilityTests(TempTest):
    shell = ShellTests.shell

    def test_cpu_memory_and_disk_checks(self):
        base = '''INSTALL_DIR="$1/not-created"
nproc() { echo 4; }
awk() { if [[ "$*" == */proc/meminfo* ]]; then echo 8000000; else command awk "$@"; fi; }
df() { printf 'Filesystem 1024-blocks Used Available Capacity Mounted-on\\n/dev/test 99999999 0 20971520 0 /\\n'; }
'''
        for override, message in [('', None), ('nproc() { echo 1; }', 'CPUs'),
                                   ('awk() { echo 1000; }', 'RAM'),
                                   ("df() { printf 'header\\n/dev/test 100 99 1 99 /\\n'; }", 'free disk')]:
            result = self.shell(base + override + '\ncheck_resources', str(self.root))
            if message:
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)
            else:
                self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((self.root / 'not-created').exists())

    def test_network_overlap_and_managed_routes(self):
        for route, managed, good in [('default via 10.0.0.1 dev eth0', 0, True),
                                     ('10.0.0.0/8 dev eth0', 0, False),
                                     ('10.42.1.0/24 dev eth0', 0, False),
                                     ('local 10.43.0.1 dev lo table local', 0, False),
                                     ('10.44.0.0/16 dev eth0', 0, False),
                                     ('172.20.0.0/16 dev eth0', 0, True),
                                     ('10.44.0.0/16 dev lp-gvisor0', 1, True),
                                     ('10.42.0.0/24 dev cni0', 1, True),
                                     ('10.42.0.0/24 dev cni0', 0, False)]:
            result = self.shell('MANAGED="$2"; ip() { echo "$ROUTE"; }; ROUTE="$1"; check_routes', route, str(managed))
            self.assertEqual(result.returncode == 0, good, (route, result.stderr))

    def test_port_conflicts_allow_only_managed_processes(self):
        for protocol, port, managed, pids, good in [
            ('tcp', 6443, 0, 'pid=123', False), ('udp', 8472, 0, 'pid=123', False),
            ('tcp', 8935, 0, 'pid=999', False), ('tcp', 8936, 0, 'pid=999', False),
            ('tcp', 20241, 0, 'pid=999', False),
            ('tcp', 6443, 1, 'pid=123', True), ('tcp', 6443, 1, 'pid=999', False),
            ('tcp', 6443, 1, 'pid=123,pid=999', False), ('tcp', 6443, 1, '', False),
            ('tcp', 8080, 0, 'pid=999', True)]:
            socket = f'{protocol} LISTEN 0 4096 0.0.0.0:{port} 0.0.0.0:* users:(({pids}))'
            result = self.shell('''MANAGED="$2"; SOCKET="$1"
ss() { echo "$SOCKET"; }
owned_pid() { [[ "$1" == 123 ]]; }
check_ports
''', socket, str(managed))
            self.assertEqual(result.returncode == 0, good, (socket, result.stderr))

    def test_unmanaged_directory_and_invalid_marker_rejected(self):
        (self.root / 'user-data').write_text('keep')
        result = self.shell('INSTALL_DIR="$1"; check_existing_installation', str(self.root))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('nonempty', result.stderr)
        (self.root / 'state').mkdir()
        (self.root / 'state/install-dir').write_text('/somewhere-else')
        result = self.shell('INSTALL_DIR="$1"; check_existing_installation', str(self.root))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('incompatible', result.stderr)


class RecoveryTests(TempTest):
    def setUp(self):
        super().setUp()
        self.env['BOOTSTRAP_TEST_ROOT'] = str(self.root)

    def shell(self, commands, *args):
        # Fixtures run without root. Treat their owner as root, while still
        # checking permissions and symlink handling with find.
        fixture_ownership = '''
find() {
  if [[ " $* " != *' ! -uid 0 '* ]]; then command find "$@"; return; fi
  [[ $1 == "$BOOTSTRAP_TEST_ROOT" || $1 == "$BOOTSTRAP_TEST_ROOT/"* ]] || return 0
  if [[ -n ${unowned_path:-} &&
    ( $1 == "$unowned_path" || ( $unowned_path == "$1/"* && " $* " != *' -maxdepth 0 '* ) ) ]]; then
    printf '%s\n' "$unowned_path"
    return
  fi
  local index arguments=("$@")
  for (( index=1; index < $#; index++ )); do
    if [[ ${arguments[index]} == -uid ]]; then
      command find "${arguments[@]:0:index+2}" ! -uid "$(id -u)" "${arguments[@]:index+2}"
      return
    fi
  done
}
'''
        return ShellTests.shell(self, fixture_ownership + commands, *args)

    def test_interrupted_publication_resumes_for_absent_and_empty_root(self):
        for existing in (False, True):
            target = self.root / ('empty' if existing else 'absent')
            if existing:
                target.mkdir()
            failed = self.shell('''INSTALL_DIR="$1"
mv() {
  if [[ "${*: -1}" == "$INSTALL_DIR" ]]; then exit 71; fi
  if declare -F macos_mv >/dev/null; then macos_mv "$@"; else command mv "$@"; fi
}
initialize_installation
''', str(target))
            self.assertEqual(failed.returncode, 71, failed.stderr)
            self.assertFalse(target.exists())
            result = self.shell('INSTALL_DIR="$1"; initialize_installation; managed_installation', str(target))
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_empty_directory_initializes_and_nonempty_directory_is_preserved(self):
        target = self.root / 'install'
        target.mkdir()
        result = self.shell('INSTALL_DIR="$1"; initialize_installation; managed_installation', str(target))
        self.assertEqual(result.returncode, 0, result.stderr)
        other = self.root / 'unowned'
        (other / 'credentials').mkdir(parents=True)
        (other / 'credentials/operator-data').write_text('keep')
        result = self.shell('INSTALL_DIR="$1"; initialize_installation', str(other))
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual((other / 'credentials/operator-data').read_text(), 'keep')
        self.assertFalse((other / 'state/install-dir').exists())

    def test_interruption_during_write_preserves_old_file(self):
        credential = self.root / 'secret'
        credential.write_text('original')
        result = self.shell('''
mv() { exit 72; }
printf 'replacement' | atomic_write "$1"
''', str(credential))
        self.assertEqual(result.returncode, 72)
        self.assertEqual(credential.read_text(), 'original')
        result = self.shell('write_once "$1" original', str(credential))
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_damaged_cache_and_binary_are_repaired_without_partial_publication(self):
        source = self.root / 'upstream'
        source.write_text('#!/bin/sh\necho healthy\n')
        sums = self.root / 'checksums'
        sums.write_text(hashlib.sha256(source.read_bytes()).hexdigest() + '  asset\n')
        (self.root / 'asset').write_text('damaged cache')
        (self.root / 'binary').write_text('damaged installation')
        result = self.shell('''
download() { cp "$1" "$2"; }
verified_asset "$1/upstream" "$1/asset" 256 "$1/checksums"
atomic_binary "$1/asset" "$1/binary"
''', str(self.root))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.root / 'asset').read_bytes(), source.read_bytes())
        self.assertEqual((self.root / 'binary').read_bytes(), source.read_bytes())
        self.assertTrue(os.access(self.root / 'binary', os.X_OK))
        (self.root / 'binary').chmod(0o644)
        inode = (self.root / 'binary').stat().st_ino
        result = self.shell('mv() { exit 73; }; atomic_binary "$1/asset" "$1/binary"', str(self.root))
        # Identical verified binaries are reused without replacing their inode.
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.root / 'binary').stat().st_ino, inode)
        self.assertTrue(os.access(self.root / 'binary', os.X_OK))
        (self.root / 'asset').write_text('a new verified binary')
        old = (self.root / 'binary').read_bytes()
        result = self.shell('mv() { exit 73; }; atomic_binary "$1/asset" "$1/binary"', str(self.root))
        self.assertEqual(result.returncode, 73)
        self.assertEqual((self.root / 'binary').read_bytes(), old)

    def test_corrupt_checksum_cache_refreshes_and_bad_upstream_preserves_installation(self):
        version = 'v1.38.0+k3s1'
        payload = f'#!/bin/sh\necho "k3s version {version} (repaired)"\n'.encode()
        valid = (hashlib.sha256(payload).hexdigest() + '  k3s\n').encode()
        for case, metadata in [('healthy', valid), ('empty', b''), ('truncated', b'1234  k3s\n'),
                               ('ambiguous', valid * 2), ('mismatch', b'0' * 64 + b'  k3s\n'),
                               ('unavailable', None)]:
            with self.subTest(case=case):
                target = self.root / case
                cache = target / 'download/k3s' / version
                for directory in (cache, target / 'upstream', target / 'bin', target / 'state'):
                    directory.mkdir(parents=True)
                (cache / 'checksums.txt').write_bytes(b'broken cached metadata')
                (cache / 'k3s').write_bytes(b'broken cached payload')
                (target / 'upstream/k3s').write_bytes(payload)
                if metadata is not None:
                    (target / 'upstream/sha256sum-amd64.txt').write_bytes(metadata)
                binary = target / 'bin/k3s'
                binary.write_text(f'#!/bin/sh\necho "k3s version {version} (installed)"\n')
                binary.chmod(0o755)
                record = target / 'state/k3s-version'
                record.write_text(version + '\n')
                saved = {p: (p.read_bytes(), p.stat().st_ino, p.stat().st_mtime_ns)
                         for p in (binary, record, cache / 'k3s')}
                result = self.shell('''INSTALL_DIR="$1"
curl() {
  local url="${@: -1}"
  while [[ "$1" != --output ]]; do shift; done
  printf '%s\\n' "${url##*/}" >> "$INSTALL_DIR/fetches"
  cp "$INSTALL_DIR/upstream/${url##*/}" "$2"
}
install_k3s
''', str(target))
                self.assertEqual((target / 'fetches').read_text().splitlines().count('sha256sum-amd64.txt'), 1)
                if case == 'healthy':
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(binary.read_bytes(), payload)
                    self.assertEqual((cache / 'checksums.txt').read_bytes(), valid)
                    self.assertEqual(record.read_text(), version + '\n')
                    self.assertTrue(os.access(binary, os.X_OK))
                else:
                    self.assertNotEqual(result.returncode, 0)
                    for path, original in saved.items():
                        self.assertEqual((path.read_bytes(), path.stat().st_ino, path.stat().st_mtime_ns), original)
                    self.assertFalse((target / 'state/k3s-restart-required').exists())

    def test_identical_executables_and_assets_replace_untrusted_matches(self):
        upstream = self.root / 'upstream'
        upstream.write_text('verified content')
        sums = self.root / 'checksums'
        sums.write_text(hashlib.sha256(upstream.read_bytes()).hexdigest() + '  asset\n')
        for mode in ('symlink', 'writable', 'unowned'):
            with self.subTest(mode=mode):
                directory = self.root / mode
                directory.mkdir()
                for name in ('asset', 'binary'):
                    installed = directory / name
                    if mode == 'symlink':
                        installed.symlink_to(upstream)
                    else:
                        installed.write_bytes(upstream.read_bytes())
                        installed.chmod(0o775 if mode == 'writable' else 0o755)
                    inode = installed.lstat().st_ino
                    result = self.shell('''directory=$1
if [[ $4 == unowned ]]; then unowned_path="$directory/$5"; fi
download() { cp "$1" "$2"; }
if [[ $5 == binary ]]; then atomic_binary "$2" "$directory/binary"
else verified_asset "$2" "$directory/asset" 256 "$3"; fi
''', str(directory), str(upstream), str(sums), mode, name)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertFalse(installed.is_symlink())
                    self.assertNotEqual(installed.stat().st_ino, inode)
                    self.assertEqual(installed.read_bytes(), upstream.read_bytes())

    def test_gvisor_installer_replaces_partial_tree_and_reuses_complete_generation(self):
        upstream = self.root / 'upstream'
        upstream.mkdir()
        tree = self.root / 'tree'
        (tree / 'gvisor-bin').mkdir(parents=True)
        for name in ('runsc', 'containerd-shim-runsc-v1', 'gvisor-bin/helper'):
            (tree / name).write_text('#!/bin/sh\nexit 0\n')
            (tree / name).chmod(0o755)
        (tree / 'gvisor-bin/helper').chmod(0o700)
        archive = upstream / 'gvisor-x86_64.tar.bz2'
        with tarfile.open(archive, 'w:bz2') as tar:
            for path in tree.iterdir():
                tar.add(path, arcname=path.name)
        (upstream / 'SHA512SUMS').write_text(hashlib.sha512(archive.read_bytes()).hexdigest() + '  ' + archive.name + '\n')
        (self.root / 'bin').mkdir()
        gvisor_parent = self.root / 'runtimes/gvisor'
        gvisor_parent.mkdir(parents=True)
        generations = []
        for fault in ('missing-helper', 'not-executable', 'writable-helper', 'unowned-generation', 'external-generation'):
            with self.subTest(fault=fault):
                damaged = (self.root if fault == 'external-generation' else gvisor_parent) / fault
                shutil.copytree(tree, damaged)
                helper = damaged / 'gvisor-bin/helper'
                if fault == 'missing-helper':
                    helper.unlink()
                elif fault == 'not-executable':
                    helper.chmod(0o644)
                elif fault == 'writable-helper':
                    helper.chmod(0o775)
                for name in ('runsc', 'containerd-shim-runsc-v1'):
                    link = self.root / 'bin' / name
                    link.unlink(missing_ok=True)
                    link.symlink_to(damaged / name)
                result = self.shell('''INSTALL_DIR="$1"
unowned_path=$2
download() { cp "$INSTALL_DIR/upstream/${1##*/}" "$2"; }
install_gvisor
first=$(readlink -f "$INSTALL_DIR/bin/runsc")
install_gvisor
[[ "$first" == "$(readlink -f "$INSTALL_DIR/bin/runsc")" ]]
''', str(self.root), str(damaged) if fault == 'unowned-generation' else '')
                self.assertEqual(result.returncode, 0, result.stderr)
                installed = (self.root / 'bin/runsc').resolve().parent
                self.assertNotEqual(installed, damaged)
                self.assertTrue(os.access(installed / 'gvisor-bin/helper', os.X_OK))
                generations.extend((damaged, installed))
        self.assertTrue(all(path.exists() for path in generations))

    def test_k3s_prepare_requires_root_control_of_installation_path(self):
        ancestor = self.root / 'parent'
        install = ancestor / 'installation'
        binary = install / 'bin/k3s'
        binary.parent.mkdir(parents=True)
        binary.touch()
        task = '''unowned_path=$2 fixture_startup=${3:-}
systemctl() { printf '%s\n' "$fixture_startup"; }
INSTALL_DIR=$1 check_host_upgrade_paths
'''
        result = self.shell(task, str(install), '')
        self.assertEqual(result.returncode, 0, result.stderr)
        for writable in (ancestor, binary.parent, binary):
            with self.subTest(writable=writable):
                writable.chmod(0o775)
                result = self.shell(task, str(install), '')
                writable.chmod(0o755)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f'installation path must be controlled by root: {writable}', result.stderr)
        result = self.shell(task, str(install), str(binary))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(f'installation path must be controlled by root: {binary}', result.stderr)
        target = binary.with_name('other-k3s')
        binary.rename(target)
        binary.symlink_to(target)
        result = self.shell(task, str(install), '')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(f'installation path must be controlled by root: {binary}', result.stderr)
        (install / 'config').mkdir()
        (install / 'config/kubeconfig.yaml').touch()
        target.chmod(0o755)
        result = self.shell('''INSTALL_DIR=$1
kube() { echo unexpected-kube-invocation; }
diagnostics
''', str(install))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn('unexpected-kube-invocation', result.stdout + result.stderr)
        self.assertIn(f'installation path must be controlled by root: {binary}', result.stderr)
        binary.unlink()
        target.rename(binary)

        lookup = binary.parent / 'awk'
        lookup.symlink_to(binary)
        result = self.shell(task, str(install), '')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(f'installation path must be controlled by root: {lookup}', result.stderr)
        lookup.unlink()

        recorder = binary.parent / 'livepeer-record-version'
        recovery = install / 'lib/recovery.sh'
        for missing in (recorder, recovery):
            result = self.shell(task, str(install), '', str(recorder))
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('K3s restart helpers are missing', result.stderr)
            missing.parent.mkdir(parents=True, exist_ok=True)
            missing.touch()
            missing.chmod(0o755 if missing == recorder else 0o644)
        result = self.shell(task, str(install), '', str(recorder))
        self.assertEqual(result.returncode, 0, result.stderr)

        generation = install / 'runtimes/gvisor/generation'
        generation.mkdir(parents=True)
        for name in ('runsc', 'containerd-shim-runsc-v1'):
            executable = generation / name
            executable.touch()
            (binary.parent / name).symlink_to(executable)
        result = self.shell(task, str(install), '')
        self.assertEqual(result.returncode, 0, result.stderr)
        (generation / 'runsc').chmod(0o775)
        result = self.shell(task, str(install), '')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('uncontrolled gVisor executable:', result.stderr)

    def test_host_components_wait_for_sandboxes_and_record_after_rollout(self):
        node = 'a' * 26
        image = 'registry.invalid/livepeer/runtime@sha256:' + 'f' * 64
        for directory in ('state', 'credentials', 'volumes/installed-software'):
            (self.root / directory).mkdir(parents=True)
        (self.root / 'state/install-dir').write_text(str(self.root) + '\n')
        (self.root / 'credentials/node-id').write_text(node + '\n')
        receipt = self.root / 'volumes/installed-software/host-release.json'
        task = '''root="$1" fixture_node="$2" image="$3" pods="$4" task_id="$5" publication="$6" repair_cutoff="${7:-}"
deployment="$root/source.json"
checkpoint="$root/state/host-source-template.json"
fixture_template='{"metadata":{"uid":"fixture","resourceVersion":"1","generation":1},"spec":{"template":{"image":"previous"}},"status":{"observedGeneration":1,"replicas":1,"updatedReplicas":1,"readyReplicas":1}}'
if [[ -f "$checkpoint" ]]; then
  jq --arg image "$image" '.spec.template.image = $image' <<< "$fixture_template" > "$deployment"
else
  printf '%s' "$fixture_template" > "$deployment"
fi
LIVEPEER_UPGRADE_JOB=upgrade-fixture
lock_installation() { :; }
check_host_upgrade_paths() { :; }
sleep() { SECONDS=$((SECONDS + 300)); }
timeout() {
  case "$*" in
    *"containers list") printf 'CONTAINER IMAGE RUNTIME\nsandbox example.io/smoke io.containerd.runsc.v1\n';;
    *"tasks list -q") printf '%s' "$task_id";;
    *) return 1;;
  esac
}
install_gvisor() {
  jq -e '.spec.template.image == "previous"' "$deployment" >/dev/null
  echo gvisor
}
install_flux() { echo flux; }
install_nvidia_cdi_hook() { echo cdi-hook; }
render_gpu_runtime() { echo gpu-runtime; }
copy_templates() { :; }
apply_flux() { echo controllers; }
render_template() { :; }
wait_traefik_release() { echo traefik; }
gvisor_smoke_test() { echo smoke; }
update_gpu_smoke_test() { echo gpu-smoke; }
record_host_release() { echo receipt; echo verified > "$root/volumes/installed-software/host-release.json"; }
install() { :; }
atomic_binary() { :; }
atomic_write() { cat > "$1"; }
kube() {
  case "$*" in
    "-n system-upgrade get plan livepeer-host-components "*) jq -nc --args '{spec:{upgrade:{args:$ARGS.positional,image:$ARGS.positional[3]}}}' "$root" "$fixture_node" v1.37.2+k3s1 "$image" "$repair_cutoff";;
    "-n system-upgrade get plan livepeer-k3s -o json") printf '%s' '{"spec":{"nodeSelector":{}}}';;
    "-n system-upgrade get job upgrade-fixture -o json") jq -nc '{status:{startTime:(now|todateiso8601)},spec:{activeDeadlineSeconds:3600}}';;
    "get nodes "*) printf '%s' '{"items":[{"status":{"nodeInfo":{"kubeletVersion":"v1.37.2+k3s1"},"conditions":[{"type":"Ready","status":"True"}]}}]}';;
    "get pods -A -o json") printf '%s' "$pods";;
    "-n livepeer delete pod/livepeer-gvisor-smoke "*) :;;
    *"-n flux-system get deployment livepeer-http-source -o json") cat "$deployment";;
    *"-n flux-system get pods -l app=livepeer-http-source -o json") jq -nc --arg image "$image" '{items:[{metadata:{name:"source"},spec:{containers:[{image:$image}]},status:{conditions:[{type:"Ready",status:"True"}]}}]}';;
    "-n flux-system patch deployment livepeer-http-source "*"--dry-run=server -o json")
      jq --arg image "$image" '.spec.template.image = $image' "$deployment";;
    "-n flux-system patch deployment livepeer-http-source --type=strategic "*)
      jq --arg image "$image" '.spec.template.image = $image' <<< "$fixture_template" > "$deployment"
      echo runtime;;
    "-n flux-system patch deployment livepeer-http-source --type=json "*)
      jq -e --argjson patch "$8" '
        select($patch[0].value == .metadata.uid and $patch[1].value == .spec.template) |
        .spec.template = $patch[2].value
      ' "$deployment" > "$deployment.rollback"
      mv "$deployment.rollback" "$deployment";;
    "-n flux-system rollout status deployment/livepeer-http-source "*) :;;
    *"get --raw="*"/proxy/published") [[ "$publication" == ready ]];;
    *) echo "unexpected kube call: $*" >&2; return 1;;
  esac
}
upgrade_host_components "$root" "$fixture_node" v1.37.2+k3s1 "$image" "$repair_cutoff"
'''
        active = json.dumps({'items': [{'spec': {'runtimeClassName': 'gvisor'}, 'status': {'phase': 'Running'}}]})
        result = self.shell(task, str(self.root), node, image, active, '', 'ready')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('waiting for gVisor pods to drain', result.stderr)
        self.assertEqual(result.stdout, '')
        for runtime_class in ('gvisor-gpu', 'gvisor-gpu-video'):
            gpu_pod = json.dumps({'items': [{'spec': {'runtimeClassName': runtime_class}, 'status': {'phase': 'Running'}}]})
            result = self.shell(task, str(self.root), node, image, gpu_pod, '', 'ready')
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('waiting for gVisor pods to drain', result.stderr)
        result = self.shell(task, str(self.root), node, image, '{"items":[]}', 'sandbox', 'ready')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('waiting for host runsc tasks to stop', result.stderr)
        self.assertEqual(result.stdout, '')
        result = self.shell(task, str(self.root), node, image, '{"items":[]}', '', 'failed')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('replacement HTTP source failed to publish', result.stderr)
        self.assertEqual(json.loads((self.root / 'source.json').read_text())['spec']['template'], {'image': 'previous'})
        self.assertFalse((self.root / 'state/host-source-template.json').exists())
        self.assertFalse(receipt.exists())

        (self.root / 'state/host-source-template.json').write_text(json.dumps({
            'uid': 'fixture', 'previous': {'image': 'previous'}, 'attempted': {'image': image},
        }))
        result = self.shell(task, str(self.root), node, image, '{"items":[]}', '', 'ready')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines(), [
            'gvisor', 'flux', 'controllers', 'traefik', 'smoke', 'gpu-smoke', 'runtime', 'receipt',
        ])
        self.assertTrue(receipt.exists())
        # A superseded update must not test, and withdraw, the GPUs.
        superseded = task.replace('gvisor_smoke_test() { echo smoke; }',
                                  'gvisor_smoke_test() { echo smoke; require_current_host_plan() { die "host upgrade was superseded"; }; }')
        self.assertNotEqual(superseded, task)
        result = self.shell(superseded, str(self.root), node, image, '{"items":[]}', '', 'ready')
        self.assertIn('host upgrade was superseded', result.stderr)
        self.assertEqual(result.stdout.splitlines()[-1], 'smoke')

        # GPU machines get this release's CDI hook and GPU handler settings,
        # but only once a bootstrap run has added the handlers.
        (self.root / 'state/gpu').write_text('1\n')
        result = self.shell(task, str(self.root), node, image, '{"items":[]}', '', 'ready')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn('cdi-hook', result.stdout)
        config = self.root / 'k3s/agent/etc/containerd/config-v3.toml.tmpl'
        config.parent.mkdir(parents=True)
        config.write_text("[plugins.'io.containerd.cri.v1.runtime'.containerd.runtimes.runsc-gpu]\n")
        result = self.shell(task, str(self.root), node, image, '{"items":[]}', '', 'ready')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines(), [
            'gvisor', 'cdi-hook', 'gpu-runtime', 'flux', 'controllers', 'traefik', 'smoke', 'gpu-smoke', 'runtime', 'receipt',
        ])
        # An unreachable toolkit release keeps the installed hook and lets the update finish.
        failing = task.replace('install_nvidia_cdi_hook() { echo cdi-hook; }',
                               'install_nvidia_cdi_hook() { false; echo unreachable; }')
        result = self.shell(failing, str(self.root), node, image, '{"items":[]}', '', 'ready')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines(), [
            'gvisor', 'gpu-runtime', 'flux', 'controllers', 'traefik', 'smoke', 'gpu-smoke', 'runtime', 'receipt',
        ])
        self.assertIn('warning: kept the installed nvidia-cdi-hook', result.stderr)
        failing = task.replace('install_nvidia_cdi_hook() { echo cdi-hook; }',
                               'install_nvidia_cdi_hook() { die "upstream checksum mismatch"; }')
        result = self.shell(failing, str(self.root), node, image, '{"items":[]}', '', 'ready')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('warning: upstream checksum mismatch', result.stderr)
        config.unlink()
        (self.root / 'state/gpu').unlink()

        versions = {'flux_cli': 'v2.10.0', 'gvisor': 'release-fixture'}
        (receipt.parent / 'software.json').write_text(json.dumps(versions))
        for recorded_at, cutoff, reusable in (
            ('2000-01-02T00:00:00.000000000Z', '2000-01-01T00:00:00.000000000Z', True),
            ('2000-01-01T00:00:00.000000000Z', '2000-01-01T00:00:00.000000000Z', False),
            ('2000-01-01T00:00:00.000000000Z\n', '2000-01-01T00:00:00.000000000Z', False),
            ('invalid', '', False),
            ('2000-02-30T00:00:00.000000000Z', '', False),
            ('0001-01-01T00:00:00.000000000Z', '', False),
            ('2999-01-01T00:00:00.000000000Z', '', False),
        ):
            with self.subTest(recorded_at=recorded_at, cutoff=cutoff):
                receipt.write_text(json.dumps({'release': image.split('@sha256:')[1],
                                               'recorded_at': recorded_at, **versions}))
                result = self.shell(task, str(self.root), node, image, active, '', 'ready', cutoff)
                self.assertEqual(result.returncode == 0, reusable, result.stderr)
                if not reusable:
                    self.assertIn('waiting for gVisor pods to drain', result.stderr)

    def test_http_source_recovers_only_the_attempt_recorded_in_its_checkpoint(self):
        previous, attempted = {'image': 'previous'}, {'image': 'attempted'}
        checkpoint = self.root / 'host-source-template.json'
        task = '''checkpoint="$1" fixture="$2"
kube() {
  case "$*" in
    "-n flux-system get deployment livepeer-http-source -o json") printf '%s' "$fixture";;
    "-n flux-system patch deployment livepeer-http-source --type=json "*) printf '%s' "$8";;
    "-n flux-system rollout status deployment/livepeer-http-source "*) :;;
    *) return 1;;
  esac
}
restore_http_source "$checkpoint"
'''
        for uid, template in [('original', attempted), ('new-uid', attempted), ('original', {'image': 'edited'})]:
            with self.subTest(uid=uid, template=template):
                checkpoint.write_text(json.dumps({'uid': 'original', 'previous': previous, 'attempted': attempted}))
                deployment = json.dumps({'metadata': {'uid': uid}, 'spec': {'template': template}})
                result = self.shell(task, str(checkpoint), deployment)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertFalse(checkpoint.exists())
                if uid == 'original' and template == attempted:
                    self.assertEqual(json.loads(result.stdout), [
                        {'op': 'test', 'path': '/metadata/uid', 'value': 'original'},
                        {'op': 'test', 'path': '/spec/template', 'value': attempted},
                        {'op': 'replace', 'path': '/spec/template', 'value': previous},
                    ])
                else:
                    self.assertEqual(result.stdout, '')

    def test_repair_receipt_requires_a_timestamp_later_than_cutoff(self):
        (self.root / 'bin').mkdir()
        software = self.root / 'volumes/installed-software'
        software.mkdir(parents=True)
        recorder = self.root / 'bin/livepeer-record-version'
        recorder.write_text('#!/bin/bash\nexit 0\n')
        recorder.chmod(0o755)
        (software / 'software.json').write_text(json.dumps({'flux_cli': 'v2.10.0', 'gvisor': 'test-release'}))
        task = '''INSTALL_DIR="$1" probe_time="$2" REPAIR_AFTER="2026-12-01T00:00:01.000000000Z"
FLUX_VERSION=v2.10.0 GVISOR_VERSION=test-release RUNTIME_IMAGE="$3"
require_current_host_plan() { :; }
date() { printf '%s' "$probe_time"; }
record_host_release
'''
        image = 'registry.invalid/livepeer/runtime@sha256:' + 'f' * 64
        for seconds in (0, 1, 2):
            timestamp = f'2026-12-01T00:00:{seconds:02d}.000000000Z'
            result = self.shell(task, str(self.root), timestamp, image)
            receipt = software / 'host-release.json'
            if seconds < 2:
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('waiting for the host clock', result.stderr)
                self.assertFalse(receipt.exists())
            else:
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(json.loads(receipt.read_text())['recorded_at'], timestamp)

    def test_k3s_repairs_to_recorded_version_instead_of_downgrading(self):
        (self.root / 'state').mkdir()
        (self.root / 'bin').mkdir()
        (self.root / 'state/k3s-version').write_text('v1.38.0+k3s1\n')
        (self.root / 'bin/k3s').write_text('damaged')
        expected = self.root / 'healthy'
        expected.write_text('#!/bin/sh\necho "k3s version v1.38.0+k3s1 (test)"\n')
        result = self.shell('''INSTALL_DIR="$1"
download() { printf 'checksums' > "$2"; }
verified_asset() { [[ "$1" == */v1.38.0%2Bk3s1/k3s ]] || exit 90; cp "$INSTALL_DIR/healthy" "$2"; }
install_k3s
"$INSTALL_DIR/bin/k3s" --version
''', str(self.root))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('v1.38.0+k3s1', result.stdout)
        self.assertTrue((self.root / 'state/k3s-restart-required').exists())

    def test_upgrade_start_records_new_version_before_server_launch(self):
        binary = self.root / 'k3s'
        binary.write_text('#!/bin/sh\necho "k3s version v1.38.0+k3s1 (test)"\n')
        binary.chmod(0o755)
        record = self.root / 'version'
        record.write_text('v1.37.2+k3s1\n')
        result = subprocess.run(['bash', str(PROJECT / 'lib/record-version.sh'), str(binary),
                                 str(record), str(PROJECT / 'lib/recovery.sh')], env=self.env, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(record.read_text().strip(), 'v1.38.0+k3s1')


class GPUTests(TempTest):
    shell = ShellTests.shell
    LIBRARIES = ('libcuda.so.1', 'libnvidia-ml.so.1', 'libnvidia-encode.so.1', 'libnvcuvid.so.1')
    # Reads the fake host under $2; $1 is the installation.
    FAKE_HOST = '''INSTALL_DIR="$1" HOST="$2"
gpu_sys() { printf '%s' "$HOST/sys"; }
gpu_dev() { printf '%s' "$HOST/dev"; }
char_device() { [[ -e $1 ]]; }
ldconfig() { cat "$HOST/ldconfig"; }
dpkg-deb() { :; }
'''

    def host(self, version='580.196.07', libraries=None, gpu=True, bound=True, uvm=True,
             nodes=('nvidiactl', 'nvidia-uvm', 'nvidia0'), virtual=False):
        host = self.root / 'host'
        shutil.rmtree(host, ignore_errors=True)
        device = host / 'sys/bus/pci/devices/0000:00:03.0'
        device.mkdir(parents=True)
        (device / 'vendor').write_text('0x10de\n' if gpu else '0x1af4\n')
        (device / 'class').write_text('0x030200\n')
        if virtual:
            (device / 'physfn').mkdir()
        driver = host / 'sys/bus/pci/drivers/nvidia'
        driver.mkdir(parents=True)
        if bound:
            (device / 'driver').symlink_to(driver)
        if version:
            (host / 'sys/module/nvidia').mkdir(parents=True)
            (host / 'sys/module/nvidia/version').write_text(version + '\n')
        if uvm:
            (host / 'sys/module/nvidia_uvm').mkdir(parents=True)
        (host / 'dev').mkdir()
        for node in nodes:
            (host / 'dev' / node).write_text('')
        lib = host / 'lib'
        lib.mkdir()
        listing = ['8 libs found in cache `/etc/ld.so.cache\'']
        for name, found in (libraries or dict.fromkeys(self.LIBRARIES, version)).items():
            if found is None:
                continue
            (lib / (name[:-1] + found)).write_text('')
            (lib / name).symlink_to(name[:-1] + found)
            # A 32-bit build of another version comes first and is ignored.
            listing.append(f'\t{name} (libc6) => /usr/lib32/{name[:-1]}1.0.0')
            listing.append(f'\t{name} (libc6,x86-64) => {lib / name}')
        (host / 'ldconfig').write_text('\n'.join(listing) + '\n')
        return host

    def check(self, **host):
        return self.shell(self.FAKE_HOST + 'GPU_REQUEST=1\ncheck_gpu', str(self.root / 'install'), str(self.host(**host)))

    def test_ready_host(self):
        result = self.check()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('GPU ready: 1 NVIDIA GPU(s), driver 580.196.07, which gVisor release-', result.stderr)

    def test_warns_about_nvidia_runtimes_outside_gvisor(self):
        host = str(self.host())
        result = self.shell(self.FAKE_HOST + 'GPU_REQUEST=1\ncheck_gpu', str(self.root / 'install'), host)
        self.assertNotIn('nvidia-container-runtime', result.stderr)
        for runtime in ('nvidia-container-runtime', 'nvidia-container-runtime.cdi', 'nvidia-container-runtime-experimental'):
            result = self.shell(self.FAKE_HOST + f'GPU_REQUEST=1\n{runtime}() {{ :; }}\ncheck_gpu',
                                str(self.root / 'install'), host)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(f'warning: {runtime} is installed, so K3s adds an nvidia handler', result.stderr)

    def test_each_failure_says_what_to_fix(self):
        matching = dict.fromkeys(self.LIBRARIES, '580.196.07')
        for case, host, message in (
            ('no GPU', {'gpu': False}, 'none is on the PCI bus'),
            ('virtual function only', {'virtual': True}, 'none is on the PCI bus'),
            ('module not loaded', {'version': None}, 'NVIDIA kernel module is not loaded; install the NVIDIA driver'),
            ('not bound', {'bound': False}, 'no GPU uses the NVIDIA driver'),
            ('libraries newer than the module', {'libraries': {**matching, 'libcuda.so.1': '580.200.01'}},
             'libcuda.so.1 is from NVIDIA driver 580.200.01, but the loaded kernel module is 580.196.07; reboot'),
            ('no NVML', {'libraries': {**matching, 'libnvidia-ml.so.1': None}},
             'libnvidia-ml.so.1 is missing; install the user-space libraries of NVIDIA driver 580.196.07'),
            ('no NVENC', {'libraries': {**matching, 'libnvidia-encode.so.1': None}},
             'libnvidia-encode.so.1 is missing; install NVENC and NVDEC for driver 580.196.07 (on Ubuntu, '
             'libnvidia-encode-580 and libnvidia-decode-580'),
            ('old NVDEC', {'libraries': {**matching, 'libnvcuvid.so.1': '580.65.06'}},
             'error: libnvcuvid.so.1 is from driver 580.65.06 but must match 580.196.07; install NVENC'),
            ('unsupported driver', {'version': '580.196.06'},
             'NVIDIA driver 580.196.06 is not supported by gVisor release-'),
            ('no UVM', {'uvm': False}, 'nvidia-uvm kernel module is not loaded; run modprobe nvidia-uvm'),
            ('no UVM node', {'nodes': ('nvidiactl', 'nvidia0')}, '/dev/nvidia-uvm is missing; run nvidia-modprobe -u -c 0'),
            ('no GPU node', {'nodes': ('nvidiactl', 'nvidia-uvm', 'nvidia-modeset')},
             'found 0 of 1 GPU device nodes'),
        ):
            with self.subTest(case):
                result = self.check(**host)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn(message, result.stderr)
        # ld.so takes the first cache entry and, if its file is gone, only the
        # default directories, so a stale first entry calls for ldconfig even
        # with a live entry after it, of this driver or another.
        for library in ('libcuda.so.1', 'libnvidia-encode.so.1'):
            for later in ('580.196.07', '570.124.06', None):
                with self.subTest(library=library, later=later):
                    host = self.host(libraries={**dict.fromkeys(self.LIBRARIES, '580.196.07'), library: later})
                    (host / 'old').mkdir()
                    listing = (host / 'ldconfig').read_text().splitlines()
                    listing.insert(1, f'\t{library} (libc6,x86-64) => {host}/old/{library}')
                    (host / 'ldconfig').write_text('\n'.join(listing) + '\n')
                    result = self.shell(self.FAKE_HOST + 'GPU_REQUEST=1\ncheck_gpu', str(self.root / 'install'), str(host))
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertIn(f'the linker cache names a deleted file for {library}; run ldconfig', result.stderr)
        # A library file without a version in its name, and an unreadable cache.
        host = self.host()
        (host / 'lib/libcuda.so.1').unlink()
        (host / 'lib/libcuda.so.1').write_text('')
        result = self.shell(self.FAKE_HOST + 'GPU_REQUEST=1\ncheck_gpu', str(self.root / 'install'), str(host))
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn('cannot read the version of libcuda.so.1 from ldconfig -p; it should link to a file such as '
                      'libcuda.so.<driver version>', result.stderr)
        result = self.shell(self.FAKE_HOST + 'GPU_REQUEST=1\nldconfig() { return 1; }\ncheck_gpu',
                            str(self.root / 'install'), str(self.host()))
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn('ldconfig -p failed; rebuild the linker cache with ldconfig', result.stderr)
        # After an upgrade without ldconfig: the cached link dangles, or its directory is gone.
        for case in ('dangling link', 'directory gone'):
            with self.subTest(case):
                host = self.host()
                if case == 'dangling link':
                    (host / 'lib/libcuda.so.580.196.07').unlink()
                else:
                    listing = (host / 'ldconfig').read_text().replace(f'=> {host}/lib/libcuda.so.1', f'=> {host}/gone/libcuda.so.1')
                    (host / 'ldconfig').write_text(listing)
                result = self.shell(self.FAKE_HOST + 'GPU_REQUEST=1\ncheck_gpu', str(self.root / 'install'), str(host))
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn('the linker cache names a deleted file for libcuda.so.1; run ldconfig', result.stderr)
        # glibc-hwcaps entries are not where NVIDIA installs; the base entry counts.
        host = self.host()
        listing = (host / 'ldconfig').read_text().splitlines()
        listing.insert(1, f'\tlibcuda.so.1 (libc6,x86-64, hwcap: "x86-64-v3") => {host}/gone/libcuda.so.1')
        (host / 'ldconfig').write_text('\n'.join(listing) + '\n')
        result = self.shell(self.FAKE_HOST + 'GPU_REQUEST=1\ncheck_gpu', str(self.root / 'install'), str(host))
        self.assertEqual(result.returncode, 0, result.stderr)
        result = self.check(bound=False)
        self.assertIn('warning: GPU 0000:00:03.0 uses no driver, not the NVIDIA driver', result.stderr)
        # An unsupported driver names the supported ones on its branch.
        result = self.check(version='580.196.06')
        self.assertRegex(result.stderr, r'\(branch 580: 580\.[0-9.]+(, 580\.[0-9.]+)*\)\n')
        self.assertNotIn('535.', result.stderr)

    def test_driver_versions_compare_as_runsc_does(self):
        listing = self.root / 'gvisor/nvidia-drivers.json'
        listing.parent.mkdir()
        listing.write_text(json.dumps({'gvisor': 'release-fixture', 'nvidia_drivers': ['620.30', '580.65.06']}))
        for version, supported in (('620.30', True), ('620.30.0', True), ('620.30.00', True), ('580.65.6', True),
                                   ('580.65.07', False), ('580.65', False), ('620.3', False)):
            with self.subTest(version):
                result = self.shell('SCRIPT_DIR="$1"; gvisor_supports_driver "$2"', str(self.root), version)
                self.assertEqual(result.returncode == 0, supported, result.stderr)

    def test_flags_and_saved_choice(self):
        result = self.shell('usage')
        self.assertIn('--gpu', result.stdout)
        self.assertIn('--no-gpu', result.stdout)
        for args, request in ((['--gpu'], '1'), (['--no-gpu'], '0'), ([], ''), (['--gpu', '--no-gpu'], '0')):
            result = self.shell('parse_args "$@"; printf %s "$GPU_REQUEST"', *args)
            self.assertEqual(result.stdout, request, args)
        installed = self.root / 'volumes/installed-software'
        installed.mkdir(parents=True)
        (self.root / 'state').mkdir()

        def run(request, commands='apply_gpu_choice'):
            result = self.shell(f'INSTALL_DIR="$1"; GPU_REQUEST="$2"\n{commands}', str(self.root), request)
            self.assertEqual(result.returncode, 0, result.stderr)
            return result

        def status():
            # Not root here, so status reading goes on past the root check.
            return self.shell('INSTALL_DIR="$1"; die() { :; }; managed_installation() { :; }; systemctl() { :; }; show_status',
                              str(self.root)).stdout
        self.assertNotEqual(self.shell('INSTALL_DIR="$1"; gpu_enabled', str(self.root)).returncode, 0)
        self.assertIn('GPU support: off', status())
        # The choice is saved when a run starts, so a rerun after a failure keeps it.
        run('1')
        self.assertEqual((self.root / 'state/gpu').read_text(), '1\n')
        self.assertEqual((self.root / 'state/gpu').stat().st_mode & 0o777, 0o644)
        self.assertIn('GPU support: on, but not offered to Control Center', status())
        run('', 'gpu_enabled')
        run('', 'apply_gpu_choice; record_host_features')
        features = installed / 'host-features.json'
        recorded = json.loads(features.read_text())
        self.assertEqual(recorded['features'], {'telemetry': 1, 'gpu': 1})
        # Runtime reports gpu.json to Control Center.
        support = installed / 'gpu.json'

        def gpu_support():
            record = json.loads(support.read_text())
            self.assertRegex(record.pop('recorded_at'), r'^20\d\d-\d\d-\d\dT\d\d:\d\d:\d\dZ$')
            self.assertEqual(support.stat().st_mode & 0o777, 0o644)
            return record
        self.assertEqual(gpu_support(), {'state': 'offered'})
        self.assertIn('GPU support: on\n', status())
        # A rerun whose GPU check failed keeps the choice but withdraws the feature.
        run('', 'GPU_CHECK_FAILED=1; apply_gpu_choice; gpu_enabled')
        self.assertEqual(json.loads(features.read_text()), {**recorded, 'features': {'telemetry': 1}})
        self.assertEqual(gpu_support(), {'state': 'withdrawn', 'reason': 'check_failed'})
        run('', 'GPU_CHECK_FAILED=1 GPU_WITHDRAW_REASON=smoke_failed; record_host_features')
        self.assertEqual(gpu_support(), {'state': 'withdrawn', 'reason': 'smoke_failed'})
        run('', 'GPU_CHECK_FAILED=1; record_host_features')
        self.assertEqual(json.loads(features.read_text())['features'], {'telemetry': 1})
        self.assertIn('GPU support: on, but not offered', status())
        run('', 'record_host_features')
        recorded = json.loads(features.read_text())
        self.assertEqual(recorded['features'], {'telemetry': 1, 'gpu': 1})
        (self.root / 'state/gpu').write_text('')
        self.assertIn('GPU support: off', status())
        (self.root / 'state/gpu').write_text('1\n')
        # Turning GPU support off forgets the choice and withdraws the feature at once.
        run('0')
        self.assertFalse((self.root / 'state/gpu').exists())
        self.assertEqual(json.loads(features.read_text()), {**recorded, 'features': {'telemetry': 1}})
        self.assertEqual(gpu_support(), {'state': 'off'})
        # The last smoke test goes with it; an unreadable log line is left out.
        (self.root / 'logs').mkdir()
        (self.root / 'logs/gpu-smoke.log').write_text('skipped 2026-12-22T10:00:00Z: every GPU is in use\n')
        run('', 'record_host_features')
        self.assertEqual(gpu_support(), {'state': 'off', 'smoke': 'skipped', 'smoke_at': '2026-12-22T10:00:00Z'})
        # A run that offers GPUs keeps the last outcome until its own test.
        run('1', 'record_host_features')
        self.assertEqual(gpu_support(), {'state': 'offered', 'smoke': 'skipped', 'smoke_at': '2026-12-22T10:00:00Z'})
        (self.root / 'logs/gpu-smoke.log').write_text('passed yesterday\n')
        run('', 'record_host_features')
        self.assertEqual(gpu_support(), {'state': 'off'})
        # A failed write only warns; the status page is all that depends on it.
        support.unlink()
        support.mkdir()
        # Bootstrap's ERR trap prints its failure diagnostics; this is no failure.
        result = self.shell('INSTALL_DIR="$1"; trap "echo trapped" ERR; record_gpu_support offered; false || true; '
                            'trap -p ERR; echo continued', str(self.root))
        self.assertEqual((result.returncode, result.stdout), (0, "trap -- 'echo trapped' ERR\ncontinued\n"), result.stderr)
        self.assertIn('warning: could not record the GPU support for Control Center', result.stderr)
        support.rmdir()
        self.assertEqual(list(installed.glob('gpu.json.tmp.*')), [])
        # It removes the old record, which would still say offered after a withdrawal.
        (self.root / 'state/gpu').write_text('1\n')
        run('', 'record_host_features')
        self.assertEqual(gpu_support()['state'], 'offered')
        fail_record = ('eval "saved_$(declare -f atomic_write)"; '
                       'atomic_write() { [[ $1 != */gpu.json ]] || return 1; saved_atomic_write "$@"; }')
        result = run('', f'{fail_record}; withdraw_gpu_feature smoke_failed')
        self.assertIn('warning: could not record the GPU support for Control Center', result.stderr)
        self.assertFalse(support.exists())
        self.assertEqual(json.loads(features.read_text())['features'], {'telemetry': 1})
        # A new record already in place, when only the final sync failed, stays.
        result = run('', 'sync() { [[ ! -d $2 ]]; }; withdraw_gpu_feature smoke_failed')
        self.assertIn('warning: could not record the GPU support for Control Center', result.stderr)
        self.assertEqual(gpu_support(), {'state': 'withdrawn', 'reason': 'smoke_failed'})
        self.assertEqual(list(installed.glob('gpu.json.tmp.*')), [])
        (self.root / 'state/gpu').unlink()
        run('', 'record_host_features')
        # A failed first --gpu on a host that never offered GPUs leaves it off.
        (self.root / 'state/gpu').unlink(missing_ok=True)
        run('1', 'withdraw_gpu_feature')
        self.assertEqual(gpu_support(), {'state': 'off'})
        run('', 'apply_gpu_choice; ! gpu_enabled')
        self.assertEqual(json.loads(features.read_text())['features'], {'telemetry': 1})

    def test_credential_transitions_never_change_gpu_support(self):
        installed = self.root / 'volumes/installed-software'
        installed.mkdir(parents=True)
        (self.root / 'state').mkdir()
        (self.root / 'state/gpu').write_text('1\n')
        features = installed / 'host-features.json'
        recorded = {'recorded_at': '2026-12-22T00:00:00Z', 'features': {'telemetry': 1, 'gpu': 1}}
        for failed in ('0', '1'):
            features.write_text(json.dumps(recorded))
            result = self.shell('''FAILED="$2"
preflight() { GPU_CHECK_FAILED=$FAILED; }
lock_installation() { :; }
check_existing_installation() { :; }
transition_credentials() { echo transition; }
enroll_secrets() { :; }
main --refresh-credentials --install-dir "$1"
''', str(self.root), failed)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, 'transition\n')
            self.assertEqual(json.loads(features.read_text()), recorded)
            self.assertEqual((self.root / 'state/gpu').read_text(), '1\n')
        # A saved choice whose first run failed before adding the handlers does
        # not hold up a credential refresh: the GPU check only warns.
        host = str(self.host(uvm=False))
        result = self.shell(self.FAKE_HOST + 'CREDENTIAL_TRANSITION=refresh; ! gpu_turning_on; preflight_gpu',
                            str(self.root), host)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('warning: the nvidia-uvm kernel module is not loaded', result.stderr)

    def test_gpu_needs_more_free_disk(self):
        base = '''INSTALL_DIR="$1/not-created"
nproc() { echo 4; }
awk() { if [[ "$*" == */proc/meminfo* ]]; then echo 8000000; else command awk "$@"; fi; }
df() { printf 'Filesystem 1024-blocks Used Available Capacity Mounted-on\\n/dev/test 99999999 0 20971520 0 /\\n'; }
'''
        self.assertEqual(self.shell(base + 'check_resources', str(self.root)).returncode, 0)
        result = self.shell(base + 'GPU_REQUEST=1; check_resources', str(self.root))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('at least 40 GiB free disk is required for GPU app images', result.stderr)
        # A saved choice without the handlers, as after a failed first run, still needs the space.
        (self.root / 'not-created/state').mkdir(parents=True)
        (self.root / 'not-created/state/gpu').write_text('1\n')
        self.assertNotEqual(self.shell(base + 'check_resources', str(self.root)).returncode, 0)
        # Once the handlers are in place, app images fill the disk; later runs keep the usual minimum.
        config = self.root / 'not-created/k3s/agent/etc/containerd/config-v3.toml.tmpl'
        config.parent.mkdir(parents=True)
        config.write_text("[plugins.'io.containerd.cri.v1.runtime'.containerd.runtimes.runsc-gpu]\n")
        for request in ('', '1'):
            result = self.shell(base + f'GPU_REQUEST={request}; check_resources', str(self.root))
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_reruns_only_warn_about_gpu_problems(self):
        install = self.root / 'install'
        (install / 'state').mkdir(parents=True)
        (install / 'state/gpu').write_text('1\n')
        host = str(self.host(uvm=False))
        # Until the handlers are in place, a saved choice is checked strictly.
        result = self.shell(self.FAKE_HOST + 'preflight_gpu', str(install), host)
        self.assertEqual(result.returncode, 1)
        self.assertIn('error: the nvidia-uvm kernel module is not loaded', result.stderr)
        self.assertIn('an earlier run turned GPU support on but did not finish; fix the error above, '
                      'or rerun with --no-gpu', result.stderr)
        config = install / 'k3s/agent/etc/containerd/config-v3.toml.tmpl'
        config.parent.mkdir(parents=True)
        config.write_text("[plugins.'io.containerd.cri.v1.runtime'.containerd.runtimes.runsc-gpu]\n")
        result = self.shell(self.FAKE_HOST + 'preflight_gpu; echo continued', str(install), host)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, 'continued\n')
        self.assertIn('warning: the nvidia-uvm kernel module is not loaded', result.stderr)
        self.assertIn('GPU apps cannot run on this host until the GPU check passes', result.stderr)
        self.assertNotIn('error:', result.stderr)
        result = self.shell(self.FAKE_HOST + 'preflight_gpu; gpu_enabled && ! gpu_offered', str(install), host)
        self.assertEqual(result.returncode, 0, result.stderr)
        # Asking for GPU support again checks strictly, and a host that offers
        # GPUs stops offering them; --check-only changes nothing.
        (install / 'state/install-dir').write_text(f'{install}\n')
        features = install / 'volumes/installed-software/host-features.json'
        features.parent.mkdir(parents=True)
        offered = json.dumps({'recorded_at': '2026-12-22T00:00:00Z', 'features': {'telemetry': 1, 'gpu': 1}})
        features.write_text(offered)
        result = self.shell(self.FAKE_HOST + 'GPU_REQUEST=1; CHECK_ONLY=1; preflight_gpu; echo continued', str(install), host)
        self.assertEqual(result.returncode, 1)
        self.assertIn('error: the nvidia-uvm kernel module is not loaded', result.stderr)
        self.assertEqual(features.read_text(), offered)
        # The temporary directory is not root-controlled; record the path check instead.
        locked = (self.FAKE_HOST + 'GPU_REQUEST=1; lock_installation() { LOCK; }\n'
                  'check_host_paths() { echo "paths checked: $*"; }; preflight_gpu; echo continued')
        # A running bootstrap keeps the lock: the run says the host may still offer GPUs.
        result = self.shell(locked.replace('LOCK', 'die "another Livepeer bootstrap is running"'), str(install), host)
        self.assertEqual(result.returncode, 1)
        self.assertIn('warning: another Livepeer bootstrap is running', result.stderr)
        self.assertIn('this host may still offer GPUs to Control Center', result.stderr)
        self.assertIn('the GPU check failed; fix the error above, then rerun with --gpu', result.stderr)
        self.assertEqual(features.read_text(), offered)
        result = self.shell(locked.replace('LOCK', ':'), str(install), host)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, 'paths checked: state state/install-dir\n'
                                        'paths checked: volumes volumes/installed-software '
                                        'volumes/installed-software/host-features.json volumes/installed-software/gpu.json\n')
        self.assertIn('error: the nvidia-uvm kernel module is not loaded', result.stderr)
        self.assertIn('the GPU check failed; fix the error above, then rerun with --gpu', result.stderr)
        self.assertEqual(json.loads(features.read_text())['features'], {'telemetry': 1})
        result = self.shell(self.FAKE_HOST + 'preflight_gpu', str(install), str(self.host()))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn('warning', result.stderr)
        # After a failed GPU smoke test, reruns do not offer GPUs again; --gpu
        # tries again.
        (install / 'logs').mkdir()
        (install / 'logs/gpu-smoke.log').write_text('failed 2026-12-22T00:00:00Z: nvidia-smi did not list a GPU\n')
        result = self.shell(self.FAKE_HOST + 'preflight_gpu; gpu_enabled && ! gpu_offered', str(install), str(self.host()))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('warning: the last GPU smoke test failed', result.stderr)
        self.assertIn('fix the cause, then rerun with --gpu', result.stderr)
        status = self.shell('INSTALL_DIR="$1"; gpu_status', str(install)).stdout
        self.assertEqual(status, 'on, but not offered to Control Center: the last GPU smoke test failed; '
                                 'fix the cause, then rerun with --gpu')
        result = self.shell(self.FAKE_HOST + 'GPU_REQUEST=1; preflight_gpu; gpu_offered', str(install), str(self.host()))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn('warning', result.stderr)
        (install / 'logs/gpu-smoke.log').write_text('skipped 2026-12-22T00:00:00Z: every GPU is in use\n')
        result = self.shell(self.FAKE_HOST + 'preflight_gpu; gpu_offered', str(install), str(self.host()))
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_no_gpu_waits_for_gpu_pods(self):
        config = self.root / 'k3s/agent/etc/containerd/config-v3.toml.tmpl'
        config.parent.mkdir(parents=True)
        config.write_text(f'cni_conf_dir = "{self.root}/config/gvisor-cni"\n'
                          "[plugins.'io.containerd.cri.v1.runtime'.containerd.runtimes.runsc-gpu]\n")
        pods = json.dumps({'items': [
            {'metadata': {'namespace': 'livepeer-apps', 'name': 'gpu-app'},
             'spec': {'runtimeClassName': 'gvisor-gpu-video'}, 'status': {'phase': 'Running'}},
            {'metadata': {'namespace': 'livepeer-apps', 'name': 'done'},
             'spec': {'runtimeClassName': 'gvisor-gpu'}, 'status': {'phase': 'Succeeded'}},
            {'metadata': {'namespace': 'livepeer-apps', 'name': 'cpu-app'},
             'spec': {'runtimeClassName': 'gvisor'}, 'status': {'phase': 'Running'}}]})
        commands = '''INSTALL_DIR="$1"; GPU_REQUEST=0
sleep() { :; }
systemctl() { [[ "$*" == "is-active --quiet $UNIT" ]]; }
kube() {
  case "$*" in
    '-n livepeer delete pod/livepeer-gpu-smoke '*) ;;
    'get pods -A -o json') printf '%s' "$PODS" ;;
    *) return 1 ;;
  esac
}
render_template() { echo rendered; exit 0; }
write_host_configuration
'''
        self.env['PODS'] = pods
        result = self.shell(commands, str(self.root))
        self.assertEqual(result.returncode, 1)
        self.assertIn('GPU Pods still run (livepeer-apps/gpu-app); stop their apps, then rerun with --no-gpu', result.stderr)
        self.assertNotIn('rendered', result.stdout)
        # Refused before it forgets the choice or withdraws the feature.
        (self.root / 'state').mkdir()
        (self.root / 'state/gpu').write_text('1\n')
        features = self.root / 'volumes/installed-software/host-features.json'
        features.parent.mkdir(parents=True)
        features.write_text(json.dumps({'recorded_at': '2026-12-22T00:00:00Z', 'features': {'telemetry': 1, 'gpu': 1}}))
        result = self.shell(commands.replace('write_host_configuration', 'apply_gpu_choice'), str(self.root))
        self.assertEqual(result.returncode, 1)
        self.assertIn('GPU Pods still run (livepeer-apps/gpu-app)', result.stderr)
        self.assertEqual((self.root / 'state/gpu').read_text(), '1\n')
        self.assertEqual(json.loads(features.read_text())['features'], {'telemetry': 1, 'gpu': 1})
        self.env['PODS'] = json.dumps({'items': json.loads(pods)['items'][1:]})
        result = self.shell(commands, str(self.root))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, 'rendered\n')
        result = self.shell(commands.replace("printf '%s' \"$PODS\"", 'false'), str(self.root))
        self.assertEqual(result.returncode, 1)
        self.assertIn('cannot list Pods to check that no GPU Pods run', result.stderr)
        # A host whose K3s fails can still turn GPUs off, once no GPU sandbox
        # runs: K3s stops only its main process, and sandboxes outlive it.
        self.env['PODS'] = pods
        proc = self.root / 'proc'
        pod = '0::/kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-podb29f.slice/cri-containerd-6bf9.scope\n'
        for pid, args, cgroup in (('101', ['runsc-sandbox', '--nvproxy=true', 'boot'], pod),
                                  ('102', ['runsc-sandbox', '--platform=systrap', 'boot'], pod),
                                  ('103', ['python3', '--nvproxy=true'], pod),
                                  ('104', ['runsc-sandbox', '--nvproxy=false', 'boot'], pod),
                                  ('105', ['runsc-sandbox', '-nvproxy', 'boot'], pod),
                                  ('106', ['runsc-sandbox', '--nvproxy=T', 'boot'], pod),
                                  # The last value wins, and tRuE is not a Go bool.
                                  ('108', ['runsc-sandbox', '--nvproxy=true', '--nvproxy=false'], pod),
                                  ('109', ['runsc-sandbox', '--nvproxy=tRuE'], pod),
                                  # Only global flags, before the subcommand, count.
                                  ('110', ['runsc-sandbox', '--platform=systrap', 'boot', '--nvproxy=true'], pod),
                                  # Another tool's sandbox, outside Kubernetes.
                                  ('107', ['runsc-sandbox', '--nvproxy=true', 'boot'], '0::/system.slice/docker-1.scope\n')):
            (proc / pid).mkdir(parents=True)
            (proc / pid / 'cmdline').write_bytes(b'\0'.join(a.encode() for a in args) + b'\0')
            (proc / pid / 'cgroup').write_text(cgroup)
        stopped = commands.replace('systemctl() { [[', 'gpu_proc() { printf %s "$INSTALL_DIR/proc"; }\nsystemctl() { ! [[')
        result = self.shell(stopped, str(self.root))
        self.assertEqual(result.returncode, 1)
        self.assertIn('GPU sandboxes still run without running GPU Pods (PIDs 101 105 106)', result.stderr)
        # With K3s running, sandboxes whose Pods are gone count too.
        self.env['PODS'] = json.dumps({'items': json.loads(pods)['items'][1:]})
        result = self.shell(commands.replace('systemctl() {', 'gpu_proc() { printf %s "$INSTALL_DIR/proc"; }\nsystemctl() {'),
                            str(self.root))
        self.assertEqual(result.returncode, 1)
        self.assertIn('GPU sandboxes still run without running GPU Pods (PIDs 101 105 106)', result.stderr)
        for pid in ('101', '105', '106'):
            shutil.rmtree(proc / pid)
        result = self.shell(stopped, str(self.root))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, 'rendered\n')

    # A fake cluster for the GPU smoke test on the fake host in $HOST.
    SMOKE_CLUSTER = r"""gpu_sys() { printf '%s' "$HOST/sys"; }
# nvidia-smi must run outside the host update's Job.
systemd-run() {
  [[ "$*" == '--quiet --wait --collect --pipe -p RuntimeMaxSec=30 -p TimeoutStopSec=5 -- nvidia-smi '* ]] || return 9
  while [[ $1 != -- ]]; do shift; done
  shift
  VIA_SYSTEMD=1 "$@"
}
nvidia-smi() {
  [[ -n ${VIA_SYSTEMD:-} ]] || return 9
  [[ "$*" == '--query-gpu=name,memory.total --format=csv,noheader,nounits' && $NVML != fail ]] || return 9
  printf '%s\n' "$NVML"
  return "$NVML_EXIT"
}
sleep() { SECONDS=$((SECONDS + $1)); }
kube() {
  case "$*" in
    'get runtimeclass gvisor-gpu gvisor-gpu-video') [[ -n $CLASSES ]] ;;
    'get nodes -o json') [[ $NODES != fail ]] && printf '{"items":[{"status":{"allocatable":{"nvidia.com/gpu":"%s"}}}]}\n' "$GPUS" ;;
    'get pods -A -o json') [[ $PODS != fail ]] && printf '%s\n' "$PODS" ;;
    '-n livepeer-gpu get daemonset/livepeer-gpu-device-plugin') [[ -n $IMAGE ]] ;;
    '-n livepeer-gpu get daemonset/livepeer-gpu-device-plugin -o jsonpath='*) [[ $IMAGE_READ != fail ]] && printf '%s' "$IMAGE" ;;
    '-n livepeer delete pod/livepeer-gpu-smoke '*' --timeout=120s') [[ $DELETE != fail ]] ;;
    'apply -f -') [[ $APPLY != fail ]] && cat >> "$INSTALL_DIR/applied" ;;
    '-n livepeer get pod/livepeer-gpu-smoke -o jsonpath='*'.message}') printf '%s' "$MESSAGE" ;;
    '-n livepeer delete pod/livepeer-gpu-smoke --ignore-not-found --wait=false') [[ $DELETE != fail ]] ;;
    '-n livepeer get pod/livepeer-gpu-smoke -o jsonpath='*)
      # STATES, comma-separated, are the states of the first Pods applied.
      IFS=, read -ra states <<< "$STATES"
      n=$(grep -c runtimeClassName "$INSTALL_DIR/applied")
      if (( n <= ${#states[@]} )); then printf '%s' "${states[n-1]}"
      else [[ $STATE != fail ]] && printf '%s' "$STATE"; fi ;;
    '-n livepeer-gpu get pods -l app=livepeer-gpu-device-plugin -o json') [[ $PLUGIN_PODS != fail ]] && printf '%s\n' "$PLUGIN_PODS" ;;
    '-n livepeer logs livepeer-gpu-smoke --limit-bytes=4096') [[ $LOGS != fail ]] && printf '%s\n' "$LOGS" ;;
    'annotate nodes --all --overwrite livepeer.io/gpu-model'*) [[ $ANNOTATE != fail ]] && printf '%s\n' "$5" >> "$INSTALL_DIR/annotations" ;;
    '-n livepeer get events '*) printf 'Failed: container start failed\n' ;;
    *) echo "unexpected: kube $*" >&2; return 1 ;;
  esac
}
"""
    SMOKE_PASSES = {'CLASSES': '1', 'GPUS': '1', 'PODS': '{"items":[]}', 'STATE': 'Succeeded ', 'MESSAGE': '', 'DELETE': '',
                    'IMAGE_READ': '', 'APPLY': '', 'STATES': '', 'NODES': '', 'ANNOTATE': '', 'PLUGIN_PODS': '{"items":[]}',
                    'IMAGE': 'nvcr.io/nvidia/k8s-device-plugin:v0.20.2@sha256:' + '7' * 64,
                    'LOGS': 'GPU 0: NVIDIA L4 (UUID: GPU-2dac94d7)', 'NVML': 'NVIDIA L4, 23034',
                    'NVML_EXIT': '0'}

    def test_gpu_smoke_test(self):
        install = self.root / 'install'
        (install / 'logs').mkdir(parents=True)
        (install / 'state').mkdir()
        features = install / 'volumes/installed-software/host-features.json'
        features.parent.mkdir(parents=True)
        image, listed = self.SMOKE_PASSES['IMAGE'], self.SMOKE_PASSES['LOGS']
        commands = 'INSTALL_DIR="$1"; GPU_REQUEST=1; GPU_STRICT=$STRICT\n' + self.SMOKE_CLUSTER + 'gpu_smoke_test\n'
        self.env['HOST'] = str(self.host())
        gpu_pod = {'metadata': {'namespace': 'livepeer-apps', 'name': 'gpu-app'}, 'status': {'phase': 'Running'},
                   'spec': {'nodeName': 'host', 'containers': [{'resources': {'limits': {'nvidia.com/gpu': '1'}}}]}}
        # The scheduler found no room for it, so it holds no GPU.
        unbound_pod = {'metadata': {'namespace': 'livepeer-apps', 'name': 'big-app'}, 'status': {'phase': 'Pending'},
                       'spec': {'containers': [{'resources': {'limits': {'nvidia.com/gpu': '2'}}}]}}
        cpu_pod = {'metadata': {'namespace': 'livepeer-apps', 'name': 'cpu-app'}, 'status': {'phase': 'Running'},
                   'spec': {'containers': [{'resources': {'limits': {'cpu': '1'}}}]}}
        # A Pending Pod whose init container holds the GPU.
        init_pod = {'metadata': {'namespace': 'livepeer-apps', 'name': 'init-app'}, 'status': {'phase': 'Pending'},
                    'spec': {'nodeName': 'host', 'initContainers': [{'resources': {'limits': {'nvidia.com/gpu': '1'}}}],
                             'containers': [{'resources': {}}]}}

        def plugin(state, restarts=0):
            return json.dumps({'items': [{'status': {'containerStatuses': [{'restartCount': restarts, 'state': state}]}}]})

        def run(strict=False, request='1', **changes):
            self.env.update({**self.SMOKE_PASSES, 'PODS': json.dumps({'items': [cpu_pod]}), 'STRICT': '1' if strict else '0',
                             'PLUGIN_PODS': plugin({'running': {'startedAt': '2026-12-22T11:05:39Z'}}), **changes})
            features.write_text(json.dumps({'recorded_at': '2026-12-22T00:00:00Z', 'features': {'telemetry': 1, 'gpu': 1}}))
            for name in ('applied', 'annotations', 'logs/gpu-smoke.log'):
                (install / name).unlink(missing_ok=True)
            # As apply_gpu_choice saves it before the test.
            if request == '1':
                (install / 'state/gpu').write_text('1\n')
            else:
                (install / 'state/gpu').unlink(missing_ok=True)
            result = self.shell(commands.replace('GPU_REQUEST=1', 'GPU_REQUEST=' + request), str(install))
            log = install / 'logs/gpu-smoke.log'
            applied = install / 'applied'
            return (result, log.read_text() if log.exists() else '', json.loads(features.read_text())['features'],
                    applied.read_text() if applied.exists() else '')

        support = install / 'volumes/installed-software/gpu.json'
        annotations = install / 'annotations'

        def gpu_support():
            record = json.loads(support.read_text())
            del record['recorded_at']
            self.assertRegex(record.pop('smoke_at', ''), r'^20\d\d-\d\d-\d\dT\d\d:\d\d:\d\dZ$')
            return record

        # Each GPU runtime class runs nvidia-smi on a GPU, in the device
        # plugin's image.
        result, log, offered, applied = run()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(gpu_support(), {'state': 'offered', 'smoke': 'passed'})
        self.assertRegex(log, r'^passed 20\d\d-\d\d-\d\dT\d\d:\d\d:\d\dZ\n')
        self.assertIn(f'gvisor-gpu: {listed}\ngvisor-gpu-video: {listed}\n', log)
        self.assertEqual(offered, {'telemetry': 1, 'gpu': 1})
        self.assertIn('GPU smoke test passed', result.stderr)
        self.assertEqual(applied.count(f"image: '{image}'"), 2)
        self.assertIn("runtimeClassName: 'gvisor-gpu'\n", applied)
        self.assertIn("runtimeClassName: 'gvisor-gpu-video'\n", applied)
        self.assertEqual(applied.count('tolerations: [{key: nvidia.com/gpu, operator: Exists, effect: NoSchedule}]'), 2)
        self.assertNotIn('@', applied.replace(image, ''))
        # The node says which GPU the host has, without its UUID.
        self.assertEqual(annotations.read_text(), 'livepeer.io/gpu-model={"name":"NVIDIA L4","memory_mib":23034}\n')
        for listing, annotation in (
                ('NVIDIA L4, 23034\nNVIDIA L4, 23034', '={"name":"NVIDIA L4","memory_mib":23034}'),
                # Variants share a name, and some GPUs have no memory of their own.
                ('NVIDIA GeForce RTX 3060, 12288\nNVIDIA GeForce RTX 3060, 8192', '={"name":"NVIDIA GeForce RTX 3060"}'),
                ('NVIDIA GH200, 96GB, [N/A]', '={"name":"NVIDIA GH200, 96GB"}'),
                # No name is right for every app on a mixed host.
                ('NVIDIA A2, 15356\nNVIDIA A16, 15356', '-')):
            result, log, offered, applied = run(True, NVML=listing)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(log.startswith('passed '), log)
            self.assertEqual(annotations.read_text(), f'livepeer.io/gpu-model{annotation}\n')
            self.assertEqual('are of different models' in result.stderr, annotation == '-')
        # nvidia-smi can warn about a GPU that it lists.
        run(NVML='NVIDIA L4, 23034\nWARNING: infoROM is corrupted at gpu 0000:00:03.0', NVML_EXIT='14')
        self.assertEqual(annotations.read_text(), 'livepeer.io/gpu-model={"name":"NVIDIA L4","memory_mib":23034}\n')
        # Apps holding every GPU do not keep an earlier model on the node.
        result, log, offered, applied = run(PODS=json.dumps({'items': [gpu_pod]}), NVML='NVIDIA H100 80GB HBM3, 81559')
        self.assertTrue(log.startswith('skipped '), log)
        self.assertIn('NVIDIA H100 80GB HBM3', annotations.read_text())
        # Only discovery needs the name.
        for changes, warning in (({'ANNOTATE': 'fail'}, 'could not record the GPU model'),
                                 ({'NVML': 'fail'}, 'nvidia-smi, run through systemd-run and D-Bus, did not name the GPUs'),
                                 # Killed while it listed a second GPU.
                                 ({'NVML_EXIT': '124'}, 'nvidia-smi, run through systemd-run and D-Bus, did not name the GPUs'),
                                 ({'NVML': 'No devices were found'}, 'nvidia-smi, run through systemd-run and D-Bus, did not name the GPUs')):
            result, log, offered, applied = run(True, **changes)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(log.startswith('passed '), log)
            self.assertIn(f'warning: {warning}', result.stderr)
            self.assertFalse(annotations.exists())
        result, log, offered, applied = run(PODS=json.dumps({'items': [unbound_pod, cpu_pod]}))
        self.assertTrue(log.startswith('passed '), log)
        # A Pod the kubelet rejected once is tried again.
        result, log, offered, applied = run(True, STATES='Failed UnexpectedAdmissionError ')
        self.assertTrue(log.startswith('passed '), (log, result.stderr))
        self.assertEqual(applied.count('runtimeClassName'), 3)
        # So is one that failed once, also after rejections.
        for states, pods in (('Failed ', 3), ('Failed UnexpectedAdmissionError ,Failed UnexpectedAdmissionError ,Failed ', 5)):
            result, log, offered, applied = run(True, STATES=states)
            self.assertTrue(log.startswith('passed '), (log, result.stderr))
            self.assertEqual(applied.count('runtimeClassName'), pods)
        # A second Pod that cannot run does not hide the failure of the first.
        for second in ('Pending  Unschedulable', 'Failed UnexpectedAdmissionError '):
            result, log, offered, applied = run(STATES='Failed ', STATE=second, LOGS='Failed to initialize NVML',
                                                MESSAGE='0/1 nodes are available: 1 Insufficient nvidia.com/gpu.')
            self.assertRegex(log, r'^failed \S+: nvidia-smi did not list a GPU under gvisor-gpu\n')
            self.assertIn('Failed to initialize NVML', log)
            self.assertEqual(offered, {'telemetry': 1})
        # Without GPU support, nothing runs.
        result, log, offered, applied = run(request='0', CLASSES='', IMAGE='')
        self.assertEqual((result.returncode, result.stderr, log, applied), (0, '', '', ''))
        # A host that does not offer GPUs, such as after a failed test, keeps
        # the last outcome but still deletes a leftover smoke Pod, which would
        # hold a GPU.
        # As on a rerun without --gpu after a failed test.
        (install / 'logs/gpu-smoke.log').write_text('failed 2026-12-22T00:00:00Z: earlier\n')
        (install / 'state/gpu').write_text('1\n')
        result = self.shell(commands.replace('GPU_REQUEST=1', 'GPU_REQUEST= GPU_CHECK_FAILED=1')
                            .replace("'-n livepeer delete pod/livepeer-gpu-smoke --ignore-not-found --wait=false') [[ $DELETE != fail ]] ;;",
                                     "'-n livepeer delete pod/livepeer-gpu-smoke --ignore-not-found --wait=false') touch \"$INSTALL_DIR/deleted\" ;;"),
                            str(install))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((install / 'deleted').exists())
        self.assertNotIn('unexpected:', result.stderr)
        self.assertFalse((install / 'applied').exists())
        self.assertEqual((install / 'logs/gpu-smoke.log').read_text(), 'failed 2026-12-22T00:00:00Z: earlier\n')
        # If that delete fails, it only warns, and the last outcome stays.
        self.env['DELETE'] = 'fail'
        result = self.shell(commands.replace('GPU_REQUEST=1', 'GPU_REQUEST= GPU_CHECK_FAILED=1'), str(install))
        (install / 'state/gpu').unlink()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, 'warning: cannot delete the previous GPU smoke test Pod, which may hold a GPU\n')
        self.assertFalse((install / 'applied').exists())
        self.assertEqual((install / 'logs/gpu-smoke.log').read_text(), 'failed 2026-12-22T00:00:00Z: earlier\n')
        # Control Center has not delivered the plugin, its image is still
        # pulled, or the scheduler has no room for the Pod: only a warning,
        # and the host keeps offering GPUs, even for --gpu.
        waiting = {'waiting': {'reason': 'ImagePullBackOff'}}
        for changes, reason in (
                ({'CLASSES': '', 'IMAGE': ''}, 'Control Center has not delivered the GPU device plugin'),
                ({'GPUS': '0', 'PLUGIN_PODS': plugin(waiting)}, 'the GPU device plugin has not started; see its Pod in the livepeer-gpu namespace'),
                ({'GPUS': '0', 'PLUGIN_PODS': json.dumps({'items': []})}, 'the GPU device plugin has no Pod on this node'),
                ({'STATE': 'Pending  Unschedulable', 'MESSAGE': '0/1 nodes are available: 1 Insufficient memory.'},
                 'the smoke test Pod could not be scheduled: 0/1 nodes are available: 1 Insufficient memory.'),
                ({'STATE': 'Pending  Unschedulable', 'MESSAGE': '0/1 nodes are available: 1 node(s) had untolerated taint '
                  '{nvidia.com/gpu: x}.'},
                 'the smoke test Pod could not be scheduled: 0/1 nodes are available: 1 node(s) had untolerated taint '
                 '{nvidia.com/gpu: x}.'),
                # Kubernetes API errors say nothing about the GPUs either.
                ({'GPUS': '0', 'PLUGIN_PODS': 'fail'}, 'cannot read the GPU device plugin Pod'),
                ({'DELETE': 'fail'}, 'cannot delete the previous GPU smoke test Pod'),
                ({'PODS': 'fail'}, 'cannot count the free GPUs'),
                ({'IMAGE_READ': 'fail'}, "cannot read the GPU device plugin's image"),
                ({'APPLY': 'fail'}, 'cannot create the GPU smoke test Pod'),
                ({'STATE': 'fail'}, 'cannot read the GPU smoke test Pod'),
                # The plugin is up, but the classes that come with it are not.
                ({'CLASSES': ''}, 'the GPU runtime classes are missing'),
                # The kubelet keeps rejecting the Pod while the plugin registers.
                ({'STATE': 'Failed UnexpectedAdmissionError ', 'MESSAGE': 'UnexpectedAdmissionError: Allocate failed'},
                 'the kubelet did not run the smoke test Pod: UnexpectedAdmissionError: Allocate failed'),
                ({'STATE': 'Failed OutOfnvidia.com/gpu ', 'MESSAGE': 'OutOfnvidia.com/gpu: Node didn\'t have enough resource'},
                 "the kubelet did not run the smoke test Pod: OutOfnvidia.com/gpu: Node didn't have enough resource"),
                ({'NODES': 'fail'}, 'cannot read the node'),
                # Only a Pod that succeeded needs its log.
                ({'LOGS': 'fail'}, "cannot read the GPU smoke test Pod's log")):
            for strict in (False, True):
                result, log, offered, applied = run(strict, **changes)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(log.split(': ', 1)[1], reason + '\n')
                self.assertRegex(log, r'^skipped \S+: ')
                self.assertIn(f'warning: the GPU smoke test did not run: {reason}', result.stderr)
                self.assertEqual(offered, {'telemetry': 1, 'gpu': 1})
                self.assertEqual(gpu_support(), {'state': 'offered', 'smoke': 'skipped'})
                if 'CLASSES' in changes:
                    # The wait says how long is left.
                    self.assertIn('Still waiting for the GPU device plugin; up to 9 min left.\n', result.stderr)
                    self.assertIn('Still waiting for the GPU device plugin; up to 1 min left.\n', result.stderr)
        # Apps hold every GPU, before or while the test starts its Pod.
        for changes in ({'PODS': json.dumps({'items': [gpu_pod, cpu_pod]})}, {'PODS': json.dumps({'items': [init_pod]})},
                        {'STATE': 'Pending  Unschedulable', 'MESSAGE': '0/1 nodes are available: 1 Insufficient nvidia.com/gpu.'}):
            result, log, offered, applied = run(True, **changes)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertRegex(log, r'^skipped \S+: every GPU is in use\n$')
            self.assertEqual(offered, {'telemetry': 1, 'gpu': 1})
        # An app takes the GPU between the two classes: the first pass is kept.
        result, log, offered, applied = run(True, STATES='Succeeded ,Pending  Unschedulable',
                                            MESSAGE='0/1 nodes are available: 1 Insufficient nvidia.com/gpu.')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertRegex(log, r'^skipped \S+: every GPU is in use\ngvisor-gpu: ' + re.escape(listed) + '\n$')
        self.assertEqual(offered, {'telemetry': 1, 'gpu': 1})
        # Failures withdraw the gpu feature. A rerun warns; --gpu stops.
        for changes, reason, detail in (
                ({'GPUS': '0'}, 'the GPU device plugin registered no GPUs', ''),
                # A plugin that has crashed says something about the GPUs.
                ({'GPUS': '0', 'PLUGIN_PODS': plugin(waiting, restarts=3)}, 'the GPU device plugin registered no GPUs', ''),
                # So does one that cannot be created.
                ({'GPUS': '0', 'PLUGIN_PODS': plugin({'waiting': {'reason': 'CreateContainerConfigError'}})},
                 'the GPU device plugin registered no GPUs', ''),
                ({'IMAGE': 'nvcr.io/nvidia/k8s-device-plugin:v0.20.2'}, "the GPU device plugin's image is not pinned", ''),
                ({'STATE': 'Failed ', 'LOGS': 'Failed to initialize NVML: Unknown Error'},
                 'nvidia-smi did not list a GPU under gvisor-gpu', 'Failed: container start failed\nFailed to initialize NVML'),
                ({'LOGS': 'No devices were found'}, 'nvidia-smi did not list a GPU under gvisor-gpu', 'No devices were found'),
                ({'STATE': 'Pending '}, 'nvidia-smi did not list a GPU under gvisor-gpu', 'Pod Pending  after 18'),
                # A Pod that never started has no log; that is no API error.
                ({'STATE': 'Pending ', 'LOGS': 'fail'}, 'nvidia-smi did not list a GPU under gvisor-gpu', 'Pod Pending  after 18'),
                ({'STATE': 'Failed ', 'LOGS': 'fail'}, 'nvidia-smi did not list a GPU under gvisor-gpu', 'Pod Failed  after '),
                # A Pod that hung has failed too, whatever its log.
                ({'STATE': 'Running ', 'LOGS': 'fail'}, 'nvidia-smi did not list a GPU under gvisor-gpu', 'Pod Running  after 18')):
            for strict in (False, True):
                result, log, offered, applied = run(strict, **changes)
                self.assertEqual(result.returncode, 1 if strict else 0, (changes, result.stderr))
                self.assertTrue(log.startswith('failed '), log)
                self.assertIn(reason, log.splitlines()[0])
                self.assertIn(detail, log)
                self.assertEqual(offered, {'telemetry': 1})
                self.assertEqual(gpu_support(), {'state': 'withdrawn', 'reason': 'smoke_failed', 'smoke': 'failed'})
                if strict:
                    self.assertIn(f'error: the GPU smoke test failed: {reason}', result.stderr)
                else:
                    self.assertIn(f'warning: the GPU smoke test failed: {reason}', result.stderr)
        # --status shows the last outcome while GPU support is on.
        (install / 'state/gpu').write_text('1\n')
        status = self.shell('INSTALL_DIR="$1"; die() { :; }; managed_installation() { :; }; systemctl() { :; }; show_status',
                            str(install)).stdout
        self.assertRegex(status, r'Last GPU smoke test: failed \S+: nvidia-smi did not list a GPU under gvisor-gpu\n')

    def test_host_updates_repeat_the_gpu_smoke_test(self):
        install = self.root / 'install'
        for directory in ('logs', 'state', 'volumes/installed-software', 'k3s/agent/etc/containerd'):
            (install / directory).mkdir(parents=True)
        features = install / 'volumes/installed-software/host-features.json'
        support = install / 'volumes/installed-software/gpu.json'
        config = install / 'k3s/agent/etc/containerd/config-v3.toml.tmpl'
        choice = install / 'state/gpu'
        earlier = 'passed 2026-12-22T00:00:00Z\n'
        # A host update has only the files that the Runtime image packs for it.
        packed = re.search(r'tar -cf /host-components\.tar -C runtime ((?:.*\\\n)*.*)', (PROJECT / 'Dockerfile').read_text()).group(1)
        for name in packed.replace('\\\n', ' ').split():
            (self.root / 'stage' / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(PROJECT / name, self.root / 'stage' / name)

        def run(offered=True, handlers=True, saved=True, host=None, script='require_current_host_plan() { :; }',
                stops=False, **changes):
            self.env.update({**self.SMOKE_PASSES, 'HOST': str(self.host(**(host or {}))), **changes})
            features.write_text(json.dumps({'recorded_at': '2026-12-22T00:00:00Z',
                                            'features': {'telemetry': 1, **({'gpu': 1} if offered else {})}}))
            config.write_text(".runtimes.runsc-gpu]\n" if handlers else '')
            for path, content in ((choice, '1\n' if saved else ''), (install / 'logs/gpu-smoke.log', earlier)):
                path.write_text(content)
            for path in (support, install / 'applied', install / 'annotations'):
                path.unlink(missing_ok=True)
            # As the update runs it, in a shell that stops on errors.
            result = self.shell('set -euo pipefail; INSTALL_DIR="$1" SCRIPT_DIR="$2"\n' + self.SMOKE_CLUSTER + script +
                                '\nupdate_gpu_smoke_test; echo continued $SECONDS\n', str(install), str(self.root / 'stage'))
            self.assertEqual(result.returncode, 1 if stops else 0, result.stderr)
            self.assertRegex(result.stdout, r'^$' if stops else r'^continued \d+\n$')
            self.assertNotIn('unexpected:', result.stderr)
            return result, (install / 'logs/gpu-smoke.log').read_text(), json.loads(features.read_text())['features']

        result, log, offered = run()
        self.assertRegex(log, r'^passed 20\S+\ngvisor-gpu: GPU 0: NVIDIA L4 .*\ngvisor-gpu-video: GPU 0: NVIDIA L4 ')
        self.assertNotIn('2026-12-22T00:00:00Z', log)
        self.assertEqual(offered, {'telemetry': 1, 'gpu': 1})
        self.assertEqual(json.loads(support.read_text())['smoke'], 'passed')
        self.assertIn('"name":"NVIDIA L4"', (install / 'annotations').read_text())
        # A GPU that no longer works withdraws the feature, and the update goes on.
        for changes in ({'LOGS': 'No devices were found'}, {'STATE': 'Failed ', 'LOGS': 'Failed to initialize NVML'}):
            result, log, offered = run(**changes)
            self.assertRegex(log, r'^failed 20\S+: nvidia-smi did not list a GPU under gvisor-gpu\n')
            self.assertEqual(offered, {'telemetry': 1})
            record = json.loads(support.read_text())
            self.assertEqual((record['state'], record['reason']), ('withdrawn', 'smoke_failed'))
        # An update that was superseded during the test does not withdraw it, and
        # neither does one that cannot tell. It stops, so its Job tests again.
        result, log, offered = run(LOGS='No devices were found', stops=True,
                                   script='require_current_host_plan() { die "host upgrade was superseded"; }')
        self.assertIn('this host upgrade could not confirm that it is still current', result.stderr)
        self.assertEqual((log, offered), (earlier, {'telemetry': 1, 'gpu': 1}))
        self.assertFalse(support.exists())
        # The new gVisor release does not support the driver, or Kubernetes has
        # no GPU: Control Center notices both, and an operator can fix them
        # without another run, so the host keeps offering GPUs.
        for changes, reason in (
                ({'host': {'version': '470.1.1'}}, r'gVisor release-\S+ does not support NVIDIA driver 470\.1\.1'),
                ({'GPUS': '0'}, 'Kubernetes has no GPU to allocate'),
                ({'NODES': 'fail'}, 'Kubernetes has no GPU to allocate')):
            result, log, offered = run(**changes)
            self.assertRegex(log, r'^skipped 20\S+: ' + reason + '\n$')
            self.assertEqual(offered, {'telemetry': 1, 'gpu': 1})
            self.assertFalse((install / 'applied').exists())
            self.assertLess(int(result.stdout.split()[1]), 180)
        # A driver without a readable version is left to the test.
        result, log, offered = run(host={'version': ''})
        self.assertTrue(log.startswith('passed '), log)
        # Hosts that do not offer GPUs keep their last outcome.
        for changes in ({'saved': False}, {'handlers': False}, {'offered': False}):
            result, log, offered = run(**changes)
            self.assertEqual((log, result.stderr), (earlier, ''), changes)
            self.assertFalse((install / 'applied').exists() or (install / 'annotations').exists())
        # An error in the test itself does not stop the update either.
        result, log, offered = run(script='gpu_smoke_record() { false; echo unreachable; }')
        self.assertIn('warning: the GPU smoke test stopped before it could record its outcome', result.stderr)

    @unittest.skipUnless(shutil.which('flock'), 'flock takes the installation lock')
    def test_a_hung_nvidia_smi_does_not_hold_up_a_run(self):
        # Not even SIGKILL ends a process that hangs in the driver, so nothing
        # may wait for it, and it must not keep the installation lock.
        lock, pid = self.root / 'lock', self.root / 'pid'
        started = time.monotonic()
        result = self.shell('''set -euo pipefail
GPU_LIST_WAIT=1
systemd-run() { sh -c 'echo $$ > "$1"; exec sleep 60' sh "$PID"; }
kube() { echo annotated; }
exec 9>>"$LOCK"
flock -n 9
record_gpu_model
echo continued
'''.replace('$PID', str(pid)).replace('$LOCK', str(lock)))
        try:
            self.assertEqual((result.returncode, result.stdout), (0, 'continued\n'), result.stderr)
            self.assertIn('warning: nvidia-smi, run through systemd-run and D-Bus, did not name the GPUs', result.stderr)
            self.assertLess(time.monotonic() - started, 20)
            os.kill(int(pid.read_text()), 0)
            self.assertEqual(subprocess.run(['flock', '-n', str(lock), 'true']).returncode, 0)
        finally:
            os.kill(int(pid.read_text()), signal.SIGKILL)

    def test_gpu_flags_do_not_combine_with_credential_transitions(self):
        for transition in ('--refresh-credentials', '--reenroll'):
            for flag in ('--gpu', '--no-gpu'):
                result = self.shell('parse_args "$@"', transition, flag)
                self.assertEqual(result.returncode, 1, (transition, flag))
                self.assertIn('--gpu and --no-gpu apply to installation runs', result.stderr)

    def test_host_updates_render_gpu_settings_without_a_configuration_url(self):
        (self.root / 'config').mkdir()
        result = self.shell('unset CONFIG_URL; INSTALL_DIR="$1"; NODE_ID=n; render_gpu_runtime', str(self.root))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((self.root / 'config/runsc-gpu.toml').exists())

    def test_gpu_pods_keep_the_gvisor_network(self):
        policy = (PROJECT / 'manifests/runtimeclass.yaml').read_text()
        self.assertIn("object.spec.runtimeClassName in ['gvisor', 'gvisor-gpu', 'gvisor-gpu-video']", policy)
        self.assertIn("!object.spec.hostNetwork", policy)

    def test_hint_names_the_flag_only_for_gpu_hosts(self):
        for gpu, request, hint in ((True, '', True), (False, '', False), (True, '0', False)):
            result = self.shell(self.FAKE_HOST + f'GPU_REQUEST={request}; preflight_gpu', str(self.root / 'install'),
                                str(self.host(gpu=gpu)))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual('rerun with --gpu' in result.stderr, hint, (gpu, request))

    def test_handlers_follow_the_choice(self):
        config = self.root / 'k3s/agent/etc/containerd/config-v3.toml.tmpl'
        config.parent.mkdir(parents=True)
        (self.root / 'config').mkdir()
        render = 'INSTALL_DIR="$1"; GPU_REQUEST="$2"; NODE_ID=n; CONFIG_URL=u; render_containerd_config "$3"'
        self.assertEqual(self.shell(render, str(self.root), '0', str(config)).returncode, 0)
        base = config.read_text()
        self.assertNotIn('runsc-gpu', base)
        self.assertFalse((self.root / 'config/runsc-gpu.toml').exists())
        result = self.shell(render, str(self.root), '1', str(config))
        self.assertEqual(result.returncode, 0, result.stderr)
        template = config.read_text()
        self.assertTrue(template.startswith(base))
        for handler, capabilities in (('runsc-gpu', 'compute,utility'), ('runsc-gpu-video', 'compute,utility,video')):
            self.assertIn(f'runtimes.{handler}]\n  runtime_type = "io.containerd.runsc.v1"\n'
                          f'  cni_conf_dir = "{self.root}/config/gvisor-cni"\n', template)
            self.assertIn(f'ConfigPath = "{self.root}/config/{handler}.toml"', template)
            runsc = (self.root / f'config/{handler}.toml').read_text()
            self.assertIn(f'binary_name = "{self.root}/bin/runsc"', runsc)
            self.assertIn('nvproxy = "true"', runsc)
            self.assertIn(f'nvproxy-allowed-driver-capabilities = "{capabilities}"\n', runsc)
        self.assertEqual([p.name for p in config.parent.iterdir()], [config.name])
        (self.root / 'bin').mkdir()
        (self.root / 'bin/nvidia-cdi-hook').write_text('')
        (self.root / 'download/nvidia-toolkit/v1.20.3').mkdir(parents=True)
        (self.root / 'download/gvisor').mkdir()
        self.assertEqual(self.shell('INSTALL_DIR="$1"; remove_gpu_runtime', str(self.root)).returncode, 0)
        self.assertEqual(list((self.root / 'config').iterdir()), [])
        self.assertFalse((self.root / 'bin/nvidia-cdi-hook').exists())
        self.assertEqual([p.name for p in (self.root / 'download').iterdir()], ['gvisor'])

    @unittest.skipUnless(shutil.which('dpkg-deb'), 'dpkg-deb builds the fixture packages')
    def test_cdi_hook_comes_from_the_pinned_toolkit_release(self):
        packages = self.root / 'release/release-v1.20.3-stable/packages/ubuntu18.04/amd64'
        packages.mkdir(parents=True)
        for package, hook in (('nvidia-container-toolkit-base', b'#!/bin/sh\necho hook\n'),
                              ('nvidia-container-toolkit', b'#!/bin/sh\necho other\n')):
            tree = self.root / package
            (tree / 'DEBIAN').mkdir(parents=True)
            (tree / 'DEBIAN/control').write_text(f'Package: {package}\nVersion: 1.20.3-1\nArchitecture: amd64\n'
                                                 'Maintainer: Fixture <fixture@example.invalid>\nDescription: fixture\n')
            (tree / 'usr/bin').mkdir(parents=True)
            (tree / 'usr/bin/nvidia-cdi-hook').write_bytes(hook)
            subprocess.run(['dpkg-deb', '--root-owner-group', '--build', str(tree),
                            str(packages / f'{package}_1.20.3-1_amd64.deb')], check=True, capture_output=True)
        archive = self.root / 'toolkit.tar.gz'
        subprocess.run(['tar', '-czf', str(archive), '-C', str(self.root / 'release'), 'release-v1.20.3-stable'],
                       check=True)
        install = self.root / 'install'
        (install / 'bin').mkdir(parents=True)
        commands = '''INSTALL_DIR="$1"; NVIDIA_TOOLKIT_SHA256="$2"
download() {
  [[ $1 == https://github.com/NVIDIA/nvidia-container-toolkit/releases/download/v1.20.3/nvidia-container-toolkit_1.20.3_deb_amd64.tar.gz ]]
  cp "$3" "$2"
}
install_nvidia_cdi_hook
'''
        commands = commands.replace('"$3"', '"$ARCHIVE"')
        empty = self.root / 'empty.tar.gz'
        subprocess.run(['tar', '-czf', str(empty), '-C', str(self.root), 'release/release-v1.20.3-stable/packages/ubuntu18.04'],
                       check=True)
        self.env['ARCHIVE'] = str(empty)
        # An older release's cache goes once a newer hook is installed.
        (install / 'download/nvidia-toolkit/v1.20.2').mkdir(parents=True)
        (packages / 'nvidia-container-toolkit-base_1.20.3-1_amd64.deb').rename(self.root / 'aside.deb')
        subprocess.run(['tar', '-czf', str(empty), '-C', str(self.root / 'release'), 'release-v1.20.3-stable'], check=True)
        result = self.shell(commands, str(install), hashlib.sha256(empty.read_bytes()).hexdigest())
        self.assertEqual(result.returncode, 1)
        self.assertIn('lacks an amd64 base package with nvidia-cdi-hook', result.stderr)
        self.assertEqual(list((install / 'download/nvidia-toolkit/v1.20.3').glob('extract.*')), [])
        (self.root / 'aside.deb').rename(packages / 'nvidia-container-toolkit-base_1.20.3-1_amd64.deb')
        self.env['ARCHIVE'] = str(archive)
        result = self.shell(commands, str(install), '0' * 64)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('upstream checksum mismatch', result.stderr)
        self.assertFalse((install / 'bin/nvidia-cdi-hook').exists())
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        result = self.shell(commands, str(install), digest)
        self.assertEqual(result.returncode, 0, result.stderr)
        hook = install / 'bin/nvidia-cdi-hook'
        self.assertEqual(hook.read_bytes(), b'#!/bin/sh\necho hook\n')
        self.assertEqual(hook.stat().st_mode & 0o777, 0o755)
        cache = install / 'download/nvidia-toolkit/v1.20.3'
        self.assertEqual([p.name for p in cache.parent.iterdir()], ['v1.20.3'])
        self.assertEqual((cache / 'checksums.txt').read_text(), f'{digest}  nvidia-container-toolkit_1.20.3_deb_amd64.tar.gz\n')
        self.assertEqual(list(cache.glob('extract.*')), [])

    def test_host_updates_carry_every_script_and_gpu_setting(self):
        sourced = set(re.findall(r'^source "\$SCRIPT_DIR/(lib/[a-z-]+\.sh)"$', SCRIPT.read_text(), re.M))
        self.assertIn('lib/gpu.sh', sourced)
        dockerfile = (PROJECT / 'Dockerfile').read_text()
        listed = re.search(r'tar -cf /host-components\.tar -C runtime ((?:\\\n|[^\n])+)', dockerfile)[1].split()
        self.assertLessEqual(sourced | {'config/runsc-gpu.toml', 'config/runsc-gpu-video.toml'}, set(listed))


class FirewallTests(TempTest):
    def test_atomic_update_is_limited_to_owned_table(self):
        nft = self.root / 'nft'
        nft.write_text('#!/bin/sh\nif [ "$1" = list ]; then exit 0; fi\ncat > "$BATCH_OUTPUT"\n')
        nft.chmod(0o755)
        # Fixed routes keep the batch independent of the test host's network.
        tools = self.root / 'bin'
        tools.mkdir()
        (tools / 'ip').write_text('#!/bin/sh\nprintf \'%s\' \'[{"dst":"default"},{"dst":"10.204.0.0/24","scope":"link"},'
                                  '{"dst":"127.0.0.1","scope":"host"},{"dst":"192.0.2.0/24","scope":"global"}]\'\n')
        (tools / 'ip').chmod(0o755)
        batch = self.root / 'batch'
        env = {**os.environ, 'BATCH_OUTPUT': str(batch), 'PATH': f'{tools}{os.pathsep}{os.environ["PATH"]}'}
        result = subprocess.run(['bash', str(PROJECT / 'lib/firewall.sh'),
                                 str(PROJECT / 'config/firewall.nft'), str(nft)],
                                capture_output=True, text=True, env=env)
        self.assertEqual(result.returncode, 0, result.stderr)
        rules = batch.read_text()
        self.assertTrue(rules.startswith('delete table inet livepeer_bootstrap\n'))
        self.assertNotIn('flush ruleset', rules)
        self.assertIn('iifname "lo" accept', rules)
        self.assertIn('ip saddr 10.42.0.0/16 tcp dport { 6443, 10250 } accept', rules)
        self.assertIn('ct direction reply', rules)
        self.assertLess(rules.index('iifname "lp-gvisor0" drop'),
                        rules.index('ip saddr 10.42.0.0/16 tcp dport { 6443, 10250 } accept'))
        self.assertTrue(rules.endswith('add element inet livepeer_bootstrap local_ipv4 { 10.204.0.0/24, 127.0.0.1 }\n'))

    def test_missing_policy_does_not_change_firewall(self):
        nft = self.root / 'nft'
        nft.write_text('#!/bin/sh\ntouch "$TOUCHED"\n')
        nft.chmod(0o755)
        touched = self.root / 'touched'
        result = subprocess.run(['bash', str(PROJECT / 'lib/firewall.sh'), str(self.root / 'missing'), str(nft)],
                                capture_output=True, env={**os.environ, 'TOUCHED': str(touched)})
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(touched.exists())


class StagingTests(TempTest):
    shell = ShellTests.shell

    def setUp(self):
        super().setUp()
        # Only filesystem staging runs, never installation or systemd commands.
        result = self.shell('''
INSTALL_DIR="$1"
chown() { :; }
authenticate_node
prepare_installation
stage_manifests
''', str(self.root))
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_paths_and_service_programs_are_staged_without_host_python(self):
        for path in (self.root / 'manifests').rglob('*.yaml'):
            self.assertNotRegex(path.read_text(), r'@[A-Z_]+@')
        self.assertFalse((self.root / 'desired').exists())
        self.assertNotIn((self.root / 'credentials/service-token').read_text(),
                         (self.root / 'manifests/bootstrap/deployments.yaml').read_text())

    def test_rerun_preserves_credentials_and_uses_hosted_config(self):
        token = (self.root / 'credentials/service-token').read_bytes()
        result = self.shell('''INSTALL_DIR="$1"
ENROLLMENT_TOKEN=''
unset LIVEPEER_API_URL
curl() { exit 91; }
authenticate_node
stage_manifests
''', str(self.root))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.root / 'credentials/service-token').read_bytes(), token)
        deployment = (self.root / 'manifests/bootstrap/deployments.yaml').read_text()
        self.assertIn('http://api.example/v1/nodes/', deployment)
        self.assertNotIn('name: livepeer-config', deployment)

    def test_bootstrap_waits_for_workload_creation_before_rollout(self):
        flux = self.root / 'bin/flux'
        flux.write_text('#!/bin/sh\nprintf "kind: List\\nitems: []\\n"\n')
        flux.chmod(0o755)
        steps = self.root / 'cluster-steps'
        steps.unlink(missing_ok=True)
        result = self.shell('''INSTALL_DIR="$1"
install_machine_secret() { :; }
bound=0
enroll_secrets() { bound=1; }
gvisor_smoke_target() { printf 'https://api.example/healthz'; }
kube() {
  printf '%s\\n' "$*" >> "$INSTALL_DIR/cluster-steps"
  if [[ "$*" == 'get nodes -o name' ]]; then printf 'node/test-node'; fi
  if [[ "$*" == *'create secret generic'* ]]; then printf '{}'; fi
  if [[ "$*" == *'apply -f -' ]]; then cat >/dev/null; fi
  if [[ "$*" == *'rollout status deployment/orchestrator'* ]]; then (( bound == 1 )); fi
}
bootstrap_cluster
enroll_secrets
smoke_test
''', str(self.root))
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = steps.read_text().splitlines()
        for namespace, name in (('system-upgrade', 'system-upgrade-controller'), ('livepeer', 'orchestrator')):
            creation = f'-n {namespace} wait --for=create deployment/{name} --timeout=300s'
            rollout = f'-n {namespace} rollout status deployment/{name} --timeout=300s'
            self.assertLess(calls.index(creation), calls.index(rollout))

    def test_failed_firewall_activation_stops_k3s(self):
        result = self.shell('''INSTALL_DIR="$1"
authenticate_node
atomic_symlink() { :; }
check_host_upgrade_paths() { :; }
systemctl() {
  case "$*" in
    'start livepeer-firewall.service') return 1 ;;
    'stop livepeer-k3s.service') printf 'stopped' > "$INSTALL_DIR/stopped" ;;
  esac
}
write_host_configuration
''', str(self.root))
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual((self.root / 'stopped').read_text(), 'stopped')
        self.assertIn('firewall enforcement failed', result.stderr)
        profile = self.root / 'config/gvisor-cni/10-gvisor.conflist'
        bridge = json.loads(profile.read_text())['plugins'][0]
        self.assertEqual(bridge['bridge'], 'lp-gvisor0')
        self.assertTrue(bridge['portIsolation'])
        self.assertIn(str(profile), (self.root / 'state/host-config.new').read_text())

    def test_previous_gvisor_network_requires_recreation(self):
        config = self.root / 'k3s/agent/etc/containerd/config-v3.toml.tmpl'
        config.write_text('[plugins."io.containerd.cri.v1.runtime".containerd.runtimes.runsc]\nruntime_type="io.containerd.runsc.v1"\n')
        result = self.shell('''INSTALL_DIR="$1"
atomic_symlink() { exit 91; }
systemctl() { exit 91; }
write_host_configuration
''', str(self.root))
        self.assertEqual(result.returncode, 1)
        self.assertIn('previous gVisor network layout cannot be resumed', result.stderr)

    @unittest.skipUnless(shutil.which('kubectl') and yaml, 'kubectl and PyYAML needed for manifest validation')
    def test_kustomize_uses_pinned_go_adapter_and_independent_management(self):
        result = subprocess.run(['kubectl', 'kustomize', str(self.root / 'manifests/bootstrap')], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        resources = list(yaml.safe_load_all(result.stdout))
        deployment = next(r for r in resources if r['kind'] == 'Deployment')
        container = deployment['spec']['template']['spec']['containers'][0]
        self.assertEqual(container['command'], ['/usr/local/bin/livepeer-runtime', 'http-source'])
        self.assertRegex(container['image'], r'@sha256:[0-9a-f]{64}$')
        self.assertNotIn('python', str(deployment))
        management = next(r for r in resources if r['kind'] == 'Kustomization')
        self.assertFalse(management['spec']['wait'])
        self.assertNotIn('dependsOn', management['spec'])


class GvisorSmokeTests(TempTest):
    shell = ShellTests.shell
    manifest = PROJECT / 'manifests/gvisor-smoke.yaml'

    def setUp(self):
        super().setUp()
        for directory in ('credentials', 'logs'):
            (self.root / directory).mkdir()

    def enroll(self, api):
        (self.root / 'credentials/config-url').write_text(f'{api}/v1/nodes/{"a" * 26}/config\n')

    def test_blocked_ranges_match_the_firewall(self):
        # The firewall's rule is the one that applies; the script only predicts it.
        rules = (PROJECT / 'config/firewall.nft').read_text()
        dropped, = re.findall(r'chain gvisor_egress \{.*?ip daddr \{ ([^}]+) \} drop', rules, re.S)
        self.assertIn(f"GVISOR_BLOCKED_IPV4='{dropped}'\n", SCRIPT.read_text())

    def test_requests_the_enrolled_api_when_the_firewall_allows_it(self):
        task = '''INSTALL_DIR="$1" resolved="$2"
getent() {
  local address type
  [[ "$*" == "ahostsv4 api.example" ]] || { echo "unexpected lookup: $*" >&2; return 1; }
  [[ -n "$resolved" ]] || return 2
  for address in $resolved; do
    for type in 'STREAM api.example' DGRAM RAW; do printf '%-15s %s\\n' "$address" "$type"; done
  done
}
nft() { [[ "$*" == 'get element inet livepeer_bootstrap local_ipv4 { 11.22.33.7 }' ]]; }
gvisor_smoke_target
'''
        public = 'https://example.com/'
        for api, resolved, want in (
            ('https://api.example', '8.8.8.8', 'https://api.example/healthz api.example:443:8.8.8.8'),
            ('https://api.example:443', '8.8.8.8', 'https://api.example:443/healthz api.example:443:8.8.8.8'),
            ('https://api.example/control/plane', '8.8.8.8', 'https://api.example/control/plane/healthz api.example:443:8.8.8.8'),
            # One public address is enough.
            ('https://api.example', '10.1.2.3 8.8.8.8', 'https://api.example/healthz api.example:443:8.8.8.8'),
            # Just outside the blocked ranges.
            ('https://api.example', '172.32.0.1', 'https://api.example/healthz api.example:443:172.32.0.1'),
            ('https://api.example', '100.128.0.1', 'https://api.example/healthz api.example:443:100.128.0.1'),
            # A name that does not resolve must fail the test, not skip the API.
            ('https://api.example', '', 'https://api.example/healthz'),
            ('https://api.example', '172.31.255.255', public),
            ('https://api.example:443', '172.31.255.255', public),
            ('https://api.example', '100.71.105.52', public),
            ('https://api.example', '192.168.1.5', public),
            ('https://api.example', '255.255.255.255', public),
            # The host's own networks.
            ('https://api.example', '11.22.33.7', public),
            ('https://api.example:8443', '8.8.8.8', public),
            ('http://api.example', '8.8.8.8', public),
        ):
            with self.subTest(api=api, resolved=resolved):
                self.enroll(api)
                result = self.shell(task, str(self.root), resolved)
                self.assertEqual((result.returncode, result.stdout), (0, want), result.stderr)
                self.assertEqual('keeps gVisor Pods from' in result.stderr, want == public)
                self.assertNotIn('unexpected lookup', result.stderr)
        (self.root / 'credentials/config-url').write_text('https://api.example/|e id|/v1/nodes/a/config\n')
        result = self.shell(task, str(self.root), '8.8.8.8')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('invalid saved configuration URL', result.stderr)

    def test_applies_the_probe_and_keeps_the_reason_for_a_failure(self):
        task = '''INSTALL_DIR="$1" phase="$2" printed="${3:-https://api.example/healthz api.example:443:8.8.8.8}"
gvisor_smoke_target() { printf '%s' "$printed"; }
kube() {
  case "$*" in
    *"apply -f -") cat > "$INSTALL_DIR/applied.yaml";;
    *" wait "*) [[ "$phase" == Succeeded ]];;
    *" logs "*) echo "probe $phase";;
    *" delete "*) echo "delete $phase" >> "$INSTALL_DIR/deleted";;
    *) return 1;;
  esac
}
gvisor_smoke_test
echo continued
'''
        self.assertNotIn('continued', self.shell(task, str(self.root), 'Failed').stdout)
        self.assertEqual((self.root / 'logs/gvisor-smoke.log').read_text(), 'probe Failed\n')
        result = self.shell(task, str(self.root), 'Failed')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('requests https://api.example/healthz from a gVisor Pod, did not pass', result.stderr)
        # The failed Pod stays for diagnosis until the next run.
        self.assertEqual((self.root / 'deleted').read_text(), 'delete Failed\n' * 2)
        result = self.shell(task, str(self.root), 'Succeeded')
        self.assertEqual((result.returncode, result.stdout), (0, 'continued\n'), result.stderr)
        self.assertEqual((self.root / 'logs/gvisor-smoke.log').read_text(), 'probe Succeeded\n')
        for target, url, resolve in (
            ('https://api.example/healthz api.example:443:8.8.8.8', 'https://api.example/healthz', 'api.example:443:8.8.8.8'),
            ('https://example.com/', 'https://example.com/', ''),
        ):
            self.assertEqual(self.shell(task, str(self.root), 'Succeeded', target).returncode, 0)
            applied = (self.root / 'applied.yaml').read_text()
            self.assertEqual(applied, self.manifest.read_text().replace('@PROBE_URL@', url).replace('@PROBE_RESOLVE@', resolve))
            self.assertIn(f"{{name: PROBE_URL, value: '{url}'}}, {{name: PROBE_RESOLVE, value: '{resolve}'}}", applied)
        # Outside gVisor, or with cluster DNS, the test would show nothing about apps.
        self.assertIn('  runtimeClassName: gvisor\n  dnsPolicy: None\n', applied)

    def test_probe_ends_before_bootstrap_stops_waiting(self):
        probe = self.manifest.read_text()
        window, = map(int, re.findall(r'date \+%s\) \+ (\d+)\)\)', probe))
        request, = map(int, re.findall(r'--max-time (\d+) ', probe))
        pause = max(map(int, re.findall(r'sleep (\d+)\n', probe)))
        lookup, server = map(int, re.search(r'timeout (\d+) nslookup -timeout=(\d+) ', probe).groups())
        function = SCRIPT.read_text().split('\ngvisor_smoke_test() {')[1].split('\n}\n')[0]
        wait, = map(int, re.findall(r'--timeout=(\d+)s', function))
        # The rest is for the image pull and the Pod's start.
        self.assertLessEqual(window + lookup + request + pause, wait - 20)
        self.assertGreaterEqual(window, 120)
        # Both DNS servers get their turn.
        servers, = re.findall(r'nameservers: \[([^]]+)\]', probe)
        self.assertLess(len(servers.split(',')) * server, lookup)

    def probe(self, url, env, kernel='Starting gVisor...', dns=True):
        """Runs the Pod's own script, without gVisor and with a clock that gains
        20 seconds at each look instead of its pauses."""
        script = self.manifest.read_text().split('    - |\n')[1].split('    resources:')[0]
        tools = self.root / 'tools'
        tools.mkdir(exist_ok=True)
        clock = self.root / 'clock'
        clock.write_text('0')
        for name, body in (('dmesg', f"echo '{kernel}'"), ('sleep', ':'),
                           ('timeout', 'shift; exec "$@"'),  # macOS has none.
                           ('nslookup', f'[ "$*" = "-timeout=2 -retry=2 -type=a example.com" ] && {str(dns).lower()}'),
                           ('date', f'now=$(($(cat {clock}) + 20)); echo "$now" | tee {clock}')):
            (tools / name).write_text(f'#!/bin/sh\n{body}\n')
            (tools / name).chmod(0o755)
        environment = {'PATH': f'{tools}:{self.env["PATH"]}', 'PROBE_URL': url, 'PROBE_RESOLVE': '', 'NO_PROXY': '*', **env}
        return subprocess.run(['sh', '-ec', textwrap.dedent(script)], env=environment, text=True, capture_output=True)

    def test_probe_needs_a_trusted_certificate_and_http_200(self):
        restarting = [503, 503]

        class API(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                status = {'/healthz': 200, '/moved': 302}.get(self.path, 503)
                if self.path == '/restarting':
                    status = restarting.pop() if restarting else 200
                self.send_response(status)
                self.send_header('Location', '/healthz')
                self.send_header('Content-Length', '0')
                self.end_headers()

            def log_message(self, *args):
                pass

        certificate, key = self.root / 'cert.pem', self.root / 'key.pem'
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes',
                        '-days', '1', '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost,DNS:api.invalid',
                        '-keyout', str(key), '-out', str(certificate)], check=True, capture_output=True)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certificate, key)
        server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), API)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        server.socket = context.wrap_socket(server.socket, server_side=True)
        server.handle_error = lambda *args: None  # The probe refuses connections on purpose.
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        trusted = {'CURL_CA_BUNDLE': str(certificate)}
        api = f'https://localhost:{server.server_port}'

        plain = self.stack.enter_context(serve(API))
        unknown = f'https://api.invalid:{server.server_port}/healthz'
        resolved = {'PROBE_RESOLVE': f'api.invalid:{server.server_port}:127.0.0.1'}

        result = self.probe(f'{api}/healthz', trusted)
        self.assertEqual((result.returncode, result.stdout), (0, 'gvisor-ok\n'), result.stderr)
        # An API that restarts is tried again.
        result = self.probe(f'{api}/restarting', trusted)
        self.assertEqual((result.returncode, result.stdout.count('HTTP status 503')), (0, 2), result.stderr)
        # Public DNS need not have the name, but the certificate still counts.
        result = self.probe(unknown, {**trusted, **resolved})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("using the host's answer", result.stdout)
        # Without public DNS, apps cannot resolve names, so the test must fail,
        # also for an API that is reached without it, such as this one.
        for url in (unknown, f'{api}/healthz'):
            result = self.probe(url, {**trusted, **resolved}, dns=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(set(result.stdout.splitlines()), {'public DNS does not answer'})
        for name, url, env, reason in (
            ('untrusted certificate', f'{api}/healthz', {}, 'certificate'),
            ('certificate for another host', f'https://127.0.0.1:{server.server_port}/healthz', trusted, 'certificate'),
            ('unavailable', f'{api}/other', trusted, 'HTTP status 503'),
            ('redirect', f'{api}/moved', trusted, 'HTTP status 302'),
            ('no TLS', f'{plain}/healthz', trusted, 'curl exit code 1\n'),
            ('unknown name', unknown, trusted, 'curl exit code 6\n'),
            ('unknown name, untrusted certificate', unknown, resolved, 'certificate'),
        ):
            with self.subTest(name):
                result = self.probe(url, env)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn('gvisor-ok', result.stdout)
                self.assertIn(reason, result.stdout + result.stderr)
        result = self.probe(f'{api}/healthz', trusted, kernel='Linux version 6.8')
        self.assertEqual((result.returncode, result.stdout), (1, 'this Pod does not run under gVisor\n'))


if __name__ == '__main__':
    unittest.main()
