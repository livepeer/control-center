"""Tests for tools/upstream-check.py with canned upstream responses; no network.

The checks run on a fixture tree with fixed pins, so that updating a pin in
the repository changes no expected result. Only PinTests.test_the_repositorys_
pins_can_be_read reads the repository itself.
"""
import contextlib
import hashlib
import http.client
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest
import unittest.mock
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parents[2]
try:
    import yaml  # noqa: F401
except ImportError:
    # `make test` on a Python without it runs the other tools tests; CI has it.
    if os.environ.get('CI'):
        raise
    raise unittest.SkipTest('tools/upstream-check.py needs PyYAML; see "Run it locally" in docs/development.md')
spec = importlib.util.spec_from_file_location('upstream_check', ROOT / 'tools/upstream-check.py')
upstream_check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(upstream_check)
CheckError, parse_version = upstream_check.CheckError, upstream_check.parse_version
REAL_UPSTREAM = upstream_check.Upstream

TRAEFIK_PIN = '''apiVersion: helm.cattle.io/v1
kind: HelmChartConfig
metadata: {name: traefik, namespace: kube-system}
spec:
  valuesContent: |-
    image:
      repository: library/traefik
      tag: v3.7.21@sha256:8771d62653c04d3de87c50268eae1a37506c4b3e70fa7a16cd2bfb5e45c38ee3
    service:
      spec:
        type: ClusterIP
'''
TRAEFIK_DIGEST = 'sha256:8771d62653c04d3de87c50268eae1a37506c4b3e70fa7a16cd2bfb5e45c38ee3'
TRAEFIK_UNPINNED = TRAEFIK_PIN.replace(f'    image:\n      repository: library/traefik\n      tag: v3.7.21@{TRAEFIK_DIGEST}\n', '')
assert TRAEFIK_UNPINNED != TRAEFIK_PIN
UPGRADE_DIGEST = 'sha256:' + 'b' * 64
CLOUDFLARED_DIGEST = 'sha256:' + 'd' * 64
PLUGIN_DIGEST = 'sha256:' + '7' * 64
EXPORTER_DIGEST = 'sha256:' + '6' * 64
# As the bootstrap's overlay on what `flux install` exports: it patches a
# Deployment, but not its image.
FLUX_OVERLAY = '''apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources:
- flux.yaml
patches:
- target:
    kind: Deployment
    name: kustomize-controller
  patch: |
    - op: add
      path: /spec/template/spec/containers/0/args/-
      value: --feature-gates=ExternalArtifact=true
'''

# The files that hold pins, as the repository had them before Traefik was
# pinned: K3s v1.37.2+k3s1 brings Traefik 3.7.15.
FIXTURE = {
    upstream_check.BOOTSTRAP: ('#!/usr/bin/env bash\nset -euo pipefail\n\n'
                               "K3S_VERSION='v1.37.2+k3s1'\nFLUX_VERSION='v2.10.0'\nGVISOR_VERSION='release-20261101.0'\n"
                               "NVIDIA_TOOLKIT_VERSION='v1.20.3'\n"
                               "FLUX_COMPONENTS='source-controller,kustomize-controller'\n"),
    f'{upstream_check.FLUX_OVERLAY}/kustomization.yaml': FLUX_OVERLAY,
    upstream_check.K3S_UPGRADE_IMAGE: f'v1.37.2+k3s1 rancher/k3s-upgrade@{UPGRADE_DIGEST}\n',
    upstream_check.TRAEFIK_CONFIG: TRAEFIK_UNPINNED,
    'runtime/services/Dockerfile.tunnel': ('FROM alpine:3.25\nRUN wget -O /cloudflared '
                                           'https://github.com/cloudflare/cloudflared/releases/download/2026.10.7/'
                                           'cloudflared-linux-amd64\n'),
    'deploy/compose.yaml': f'services:\n  tunnel:\n    image: cloudflare/cloudflared:2026.10.7@{CLOUDFLARED_DIGEST}\n',
    upstream_check.SUC: ('spec:\n  template:\n    spec:\n      containers:\n      - name: controller\n'
                         '        image: rancher/system-upgrade-controller:v0.21.0\n'),
    upstream_check.GPU_DEVICE_PLUGIN: ('spec:\n  template:\n    spec:\n      containers:\n      - name: device-plugin\n'
                                       f'        image: nvcr.io/nvidia/k8s-device-plugin:v0.20.2@{PLUGIN_DIGEST}\n'),
    upstream_check.GPU_EXPORTER: ('spec:\n  template:\n    spec:\n      containers:\n      - name: dcgm-exporter\n'
                                  f'        image: &dcgm-exporter nvcr.io/nvidia/k8s/dcgm-exporter:4.10.0@{EXPORTER_DIGEST}\n'
                                  '      - name: encoder-metrics\n        image: *dcgm-exporter\n'),
}


def fixture_tree(directory):
    """Write the fixture's files, so that a test can change them."""
    for name, text in FIXTURE.items():
        target = directory / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)
    return directory


def setUpModule():
    global TREE, _tree
    _tree = tempfile.TemporaryDirectory()
    TREE = fixture_tree(Path(_tree.name))


def tearDownModule():
    _tree.cleanup()


def check(fake, root=None):
    return upstream_check.check(fake, root or TREE)


@contextlib.contextmanager
def tool(fake):
    """main() reading the fixture tree and asking fake."""
    with unittest.mock.patch.object(upstream_check, 'Upstream', return_value=fake), \
            unittest.mock.patch.object(upstream_check, 'default_token', return_value=None), \
            unittest.mock.patch.object(upstream_check, 'ROOT', TREE):
        yield


def advisory(ghsa, severity, ranges, url='', score=None):
    return {'ghsa_id': ghsa, 'severity': severity, 'summary': ghsa + ' summary', 'html_url': url or 'https://x/' + ghsa,
            'withdrawn_at': None, 'cvss_severities': {'cvss_v3': {'score': score or 0.0}, 'cvss_v4': {'score': 0.0}},
            'vulnerabilities': [{'package': {'ecosystem': 'go', 'name': name}, 'vulnerable_version_range': range_,
                                 'patched_versions': patched} for name, range_, patched in ranges]}


def release(tag, published='2026-12-01', prerelease=False, draft=False):
    return {'tag_name': tag, 'published_at': published + 'T00:00:00Z', 'prerelease': prerelease, 'draft': draft}


class FakeUpstream:
    """Answers the requests that upstream_check.check makes, from the pins in
    root, the fixture tree by default."""

    def __init__(self, root=None):
        pins = {pin.component.name: pin.version for pin in upstream_check.read_pins(root or TREE)}
        self.k3s, self.flux = pins['K3s'], pins['Flux']
        self.requests = []
        self.images = {('rancher/k3s-upgrade', 'v1.37.2-k3s1'): {UPGRADE_DIGEST},
                       ('cloudflare/cloudflared', '2026.10.7'): {CLOUDFLARED_DIGEST},
                       ('library/traefik', 'v3.7.21'): {TRAEFIK_DIGEST},
                       ('nvcr.io/nvidia/k8s-device-plugin', 'v0.20.2'): {PLUGIN_DIGEST},
                       ('nvcr.io/nvidia/k8s/dcgm-exporter', '4.10.0'): {EXPORTER_DIGEST}}
        self.image_list = ('docker.io/rancher/klipper-helm:v0.13.3-build20261021\n'
                           'docker.io/rancher/klipper-lb:v0.4.17\n'
                           'docker.io/rancher/local-path-provisioner:v0.0.37\n'
                           'docker.io/rancher/mirrored-coredns-coredns:1.14.7\n'
                           'docker.io/rancher/mirrored-library-busybox:1.37.0\n'
                           'docker.io/rancher/mirrored-library-traefik:3.7.15\n'
                           'docker.io/rancher/mirrored-metrics-server:v0.9.0\n'
                           'docker.io/rancher/mirrored-pause:3.10.2\n')
        self.repository_advisories = {
            'traefik/traefik': [
                advisory('GHSA-aaaa-traefik', 'high', [
                    ('github.com/traefik/traefik/v2', '>= v2.11.46, <= v2.11.64', 'v2.11.65'),
                    ('github.com/traefik/traefik/v3', '>= v3.7.0, <= v3.7.20', 'v3.7.21')], score=8.7),
                advisory('GHSA-bbbb-traefik', 'medium', [('github.com/traefik/traefik/v3', '< v3.0.0', 'v3.0.0')]),
            ],
            # Another Go module's entry in this repository is not the CLI's.
            'fluxcd/flux2': [advisory('GHSA-cccc-flux', 'high', [
                ('github.com/fluxcd/notification-controller', '< v9.0.0', 'v9.0.0')])],
            # A repository advisory may name no package.
            'k3s-io/k3s': [advisory('GHSA-dddd-k3s', 'medium', [
                ('', '<= v1.19.12+k3s1, v1.20.8+k3s1, v1.21.2+k3s1', 'v1.19.13+k3s1')])],
            'cloudflare/cloudflared': [advisory('GHSA-eeee-cloudflared', 'high', [('cloudflared', '<=2023.3.0', '2023.3.1')])],
        }
        self.database = [
            # The database's entry for the repository's advisory; both are read.
            advisory('GHSA-dddd-k3s', 'medium', [('github.com/k3s-io/k3s', '< 1.21.3', '1.21.3')]),
            advisory('GHSA-ffff-coredns', 'low', [('github.com/coredns/coredns', '>= 1.0.0 <= 1.99 or so', '2.0.0')]),
            # Like GHSA-8fcf-v89g-xpg6: the module path without /vN is Traefik v1.
            advisory('GHSA-gggg-traefik', 'medium', [('github.com/traefik/traefik/v3', '>= 3.6.11, <= 3.7.12', '3.7.13'),
                                                      ('github.com/traefik/traefik', '> 0', '')]),
        ]
        # The controllers' releases that Flux's manifests deploy, and the module
        # paths that their go.mod files declare.
        self.controllers = {'source-controller': 'v1.10.1', 'kustomize-controller': 'v1.10.1'}
        self.go_modules = {}
        # Advisories the database returns for a module whatever their packages.
        self.database_for = {}
        self.releases = {
            'fluxcd/flux2': [release('v2.11.0-rc.1', prerelease=True), release('v2.11.0', '2026-12-05'),
                             release('v2.10.9', '2026-12-04', draft=True), release('v2.10.1', '2026-11-20'), release(self.flux)],
            'google/gvisor': [release('release-20991231.0', '2099-12-31')],
            'NVIDIA/nvidia-container-toolkit': [release('v1.20.3')],
            'NVIDIA/k8s-device-plugin': [release('v0.20.2')],
            # Before 4.8.4, tags named the DCGM version first.
            'NVIDIA/dcgm-exporter': [release('4.10.0'), release('4.6.0-4.8.3', '2026-07-15')],
            'cloudflare/cloudflared': [release('2026.10.7'), release('2026.9.0')],
            'rancher/system-upgrade-controller': [release('v0.21.0')],
            'traefik/traefik': [release('v3.7.21')],
        }

    def json(self, url, pages=upstream_check.MAX_PAGES):
        self.requests.append(url)
        if url == upstream_check.K3S_CHANNELS:
            line = 'v%d.%d' % parse_version(self.k3s).numbers[:2]
            return {'data': [{'name': line, 'latest': self.k3s.replace('+k3s1', '+k3s2')},
                             {'name': 'stable', 'latest': 'v99.1.0+k3s1'}]}
        parts = urlsplit(url)
        if parts.path.endswith('/security-advisories'):
            return self.repository_advisories.get(parts.path.split('/', 2)[2].rsplit('/', 1)[0], [])
        if parts.path == '/advisories':
            query = parse_qs(parts.query)
            assert query['type'] == ['reviewed'] and query['ecosystem'] == ['go'], query
            affects = set(query['affects'][0].split(','))
            # GitHub returns the whole advisory when any of its packages matches.
            return [entry for entry in self.database
                    if any(v['package']['name'] in affects for v in entry['vulnerabilities'] or [])] \
                + [entry for module in sorted(affects) for entry in self.database_for.get(module, [])]
        if parts.path.endswith('/releases'):
            return self.releases[parts.path.split('/', 2)[2].rsplit('/', 1)[0]]
        raise AssertionError('unexpected request ' + url)

    def file(self, repository, ref, path):
        if (repository, ref, path) == ('k3s-io/k3s', self.k3s, upstream_check.K3S_IMAGES):
            return self.image_list
        if repository == 'fluxcd/flux2' and ref == self.flux and path.startswith('manifests/bases/') \
                and path.endswith('/kustomization.yaml'):
            name = path.split('/')[2]
            release = self.controllers.get(name, 'v1.10.1')
            return (f'resources:\n- https://github.com/fluxcd/{name}/releases/download/{release}/{name}.crds.yaml\n'
                    f'- https://github.com/fluxcd/{name}/releases/download/{release}/{name}.deployment.yaml\n')
        name = repository.removeprefix('fluxcd/')
        if path == 'go.mod' and ref == self.controllers.get(name):
            module = self.go_modules.get(name, f'github.com/{repository}')
            return f'module {module}\n\ngo 1.25.0\n'
        raise AssertionError(f'unexpected file {repository}@{ref}:{path}')

    def digests(self, image, tag):
        host = image.split('/')[0]
        self.requests.append(f'{image if host in upstream_check.REGISTRIES else "docker.io/" + image}:{tag}')
        return self.images.get((image, tag), set())


class PinTests(unittest.TestCase):
    def test_the_repositorys_pins_can_be_read(self):
        # The one test of the repository itself: whatever its pins are, they read.
        pins = upstream_check.read_pins(ROOT)
        self.assertTrue({'K3s', 'Flux', 'gVisor', 'NVIDIA Container Toolkit', 'cloudflared', 'System Upgrade Controller'}
                        <= {pin.component.name for pin in pins})
        for pin in pins:
            with self.subTest(pin=pin.label, path=pin.path):
                self.assertIsNotNone(parse_version(pin.version))
                self.assertIn(pin.version, (ROOT / pin.path).read_text().splitlines()[pin.line - 1])
        self.assertLessEqual({'source-controller', 'kustomize-controller'}, set(upstream_check.flux_controllers(ROOT)))
        upstream_check.check_flux_overlay(ROOT)

    def test_the_fixtures_pins(self):
        self.assertEqual([(pin.label, pin.path, pin.line, pin.image, pin.tag, pin.digest)
                          for pin in upstream_check.read_pins(TREE)],
                         [('K3s v1.37.2+k3s1', upstream_check.BOOTSTRAP, 4, '', '', ''),
                          ('K3s v1.37.2+k3s1', upstream_check.K3S_UPGRADE_IMAGE, 1,
                           'rancher/k3s-upgrade', 'v1.37.2-k3s1', UPGRADE_DIGEST),
                          ('Flux v2.10.0', upstream_check.BOOTSTRAP, 5, '', '', ''),
                          ('gVisor release-20261101.0', upstream_check.BOOTSTRAP, 6, '', '', ''),
                          ('NVIDIA Container Toolkit v1.20.3', upstream_check.BOOTSTRAP, 7, '', '', ''),
                          ('NVIDIA device plugin v0.20.2', upstream_check.GPU_DEVICE_PLUGIN, 6,
                           'nvcr.io/nvidia/k8s-device-plugin', 'v0.20.2', PLUGIN_DIGEST),
                          ('NVIDIA dcgm-exporter 4.10.0', upstream_check.GPU_EXPORTER, 6,
                           'nvcr.io/nvidia/k8s/dcgm-exporter', '4.10.0', EXPORTER_DIGEST),
                          ('cloudflared 2026.10.7', 'runtime/services/Dockerfile.tunnel', 2, '', '', ''),
                          ('cloudflared 2026.10.7', 'deploy/compose.yaml', 3,
                           'cloudflare/cloudflared', '2026.10.7', CLOUDFLARED_DIGEST),
                          ('System Upgrade Controller v0.21.0', upstream_check.SUC, 6, '', '', '')])

    def test_a_moved_or_repeated_pin_stops_the_check(self):
        with tempfile.TemporaryDirectory() as directory:
            root = fixture_tree(Path(directory))
            bootstrap = root / upstream_check.BOOTSTRAP
            text = bootstrap.read_text()
            # A comment after a pin is not a move.
            bootstrap.write_text(text.replace("K3S_VERSION='v1.37.2+k3s1'\n", "K3S_VERSION='v1.37.2+k3s1'  # see k3s.yaml\n"))
            self.assertEqual([pin.line for pin in upstream_check.read_pins(root)
                              if pin.path == upstream_check.BOOTSTRAP and pin.component.name == 'K3s'], [4])
            bootstrap.write_text(text.replace("K3S_VERSION='", "K3S_RELEASE='"))
            with self.assertRaisesRegex(CheckError, 'expected one K3s version, found none'):
                upstream_check.read_pins(root)
            bootstrap.write_text(text + "\nGVISOR_VERSION='release-20200101.0'\n")
            with self.assertRaisesRegex(CheckError, 'expected one gVisor version'):
                upstream_check.read_pins(root)
            bootstrap.write_text(text)
            upgrade = root / upstream_check.K3S_UPGRADE_IMAGE
            for label, text in [('a tag', 'v1.37.2+k3s1 rancher/k3s-upgrade:v1.37.2-k3s1\n'),
                                ('another image', f'v1.37.2+k3s1 example/k3s-upgrade@{UPGRADE_DIGEST}\n'),
                                ('no release', f'rancher/k3s-upgrade@{UPGRADE_DIGEST}\n'),
                                ('two lines', FIXTURE[upstream_check.K3S_UPGRADE_IMAGE] * 2)]:
                with self.subTest(label), self.assertRaisesRegex(
                        CheckError, 'expected a K3s release and a rancher/k3s-upgrade image digest'):
                    upgrade.write_text(text)
                    upstream_check.read_pins(root)

    def test_an_explicit_traefik_image_replaces_the_bundled_one(self):
        with tempfile.TemporaryDirectory() as directory:
            root = fixture_tree(Path(directory))
            (root / 'runtime/config/traefik.yaml').write_text(TRAEFIK_PIN)
            fake = FakeUpstream(root)
            result = check(fake, root)
        traefik = [pin for pin in result.pins if pin.component.name == 'Traefik']
        self.assertEqual([(pin.version, pin.path, pin.line, pin.via, pin.image, pin.digest) for pin in traefik],
                         [('v3.7.21', 'runtime/config/traefik.yaml', 8, '', 'library/traefik', TRAEFIK_DIGEST)])
        self.assertIn('docker.io/library/traefik:v3.7.21', fake.requests)
        # 3.7.21 is outside every Traefik range above.
        self.assertFalse([f for f in result.findings if f.pin.component.name == 'Traefik'])

    def test_a_digest_must_be_its_tags_image(self):
        # The digest decides what runs; the tag only names the release that is checked.
        with tempfile.TemporaryDirectory() as directory:
            root = fixture_tree(Path(directory))
            (root / 'runtime/config/traefik.yaml').write_text(TRAEFIK_PIN)
            for image, path, message in [
                    (('library/traefik', 'v3.7.21'), 'runtime/config/traefik.yaml:8',
                     'is not library/traefik:v3.7.21 on Docker Hub, so it is not known to run Traefik v3.7.21'),
                    (('rancher/k3s-upgrade', 'v1.37.2-k3s1'), upstream_check.K3S_UPGRADE_IMAGE + ':1',
                     'is not rancher/k3s-upgrade:v1.37.2-k3s1 on Docker Hub, so it is not known to run K3s v1.37.2+k3s1'),
                    (('cloudflare/cloudflared', '2026.10.7'), 'deploy/compose.yaml:3',
                     'is not cloudflare/cloudflared:2026.10.7 on Docker Hub, so it is not known to run cloudflared 2026.10.7'),
                    (('nvcr.io/nvidia/k8s-device-plugin', 'v0.20.2'), upstream_check.GPU_DEVICE_PLUGIN + ':6',
                     'is not nvcr.io/nvidia/k8s-device-plugin:v0.20.2 on nvcr.io, '
                     'so it is not known to run NVIDIA device plugin v0.20.2')]:
                with self.subTest(image=image):
                    fake = FakeUpstream(root)
                    fake.images[image] = {'sha256:' + 'c' * 64}
                    with self.assertRaisesRegex(CheckError, re.escape(f'{path}: ') + 'sha256:.* ' + re.escape(message)):
                        check(fake, root)
            # A tag without a digest asks nothing of Docker Hub.
            (root / 'runtime/config/traefik.yaml').write_text(TRAEFIK_PIN.replace('@' + TRAEFIK_DIGEST, ''))
            fake = FakeUpstream(root)
            check(fake, root)
            self.assertNotIn('docker.io/library/traefik:v3.7.21', fake.requests)
            # Every image pinned by a pattern can carry a digest, and it is checked as well.
            suc = root / upstream_check.SUC
            suc.write_text(FIXTURE[upstream_check.SUC].replace(':v0.21.0', ':v0.21.0@' + UPGRADE_DIGEST))
            self.assertEqual([(pin.image, pin.tag, pin.digest) for pin in upstream_check.read_pins(root)
                              if pin.component.name == 'System Upgrade Controller'],
                             [('rancher/system-upgrade-controller', 'v0.21.0', UPGRADE_DIGEST)])
            with self.assertRaisesRegex(CheckError, 'is not rancher/system-upgrade-controller:v0.21.0 on Docker Hub'):
                check(FakeUpstream(root), root)
            for text in (':v0.21.0@latest', ':v0.21.0@sha256:abc'):
                with self.subTest(text), self.assertRaisesRegex(
                        CheckError, re.escape(upstream_check.SUC + ':6: expected a sha256 image digest')):
                    suc.write_text(FIXTURE[upstream_check.SUC].replace(':v0.21.0', text))
                    upstream_check.read_pins(root)


    def test_the_traefik_pin_is_read_as_helm_reads_it(self):
        values = TRAEFIK_PIN.split('    image:\n')[1].split('    service:\n')[0]
        image = '    image:\n' + values
        unpinned = TRAEFIK_PIN.replace(image, '')
        read = {
            'a registry line between': TRAEFIK_PIN.replace('      tag:', '      registry: docker.io\n      tag:'),
            'empty documents around it': '---\n' + TRAEFIK_PIN + '\n---\n',
            'another document that names Traefik but no image': (
                TRAEFIK_PIN + '\n---\nkind: NetworkPolicy\nspec:\n  podSelector: {matchLabels: {app.kubernetes.io/name: traefik}}\n'),
            'the tag first': TRAEFIK_PIN.replace(values, '      tag: "v3.7.21"\n      repository: docker.io/library/traefik\n'),
            'flow style': TRAEFIK_PIN.replace(image, '    image: {repository: library/traefik, tag: v3.7.21}\n'),
            'Rancher\'s mirror': TRAEFIK_PIN.replace('library/traefik', 'rancher/mirrored-library-traefik'),
            'a tag only': TRAEFIK_PIN.replace('      repository: library/traefik\n', '').replace('@' + TRAEFIK_DIGEST, ''),
            'a digest of its own': TRAEFIK_PIN.replace('@' + TRAEFIK_DIGEST, f'\n      digest: {TRAEFIK_DIGEST}'),
            'the same digest twice': TRAEFIK_PIN.replace('      tag:', f'      digest: {TRAEFIK_DIGEST}\n      tag:'),
            'quoted keys': TRAEFIK_PIN.replace(image, '    "image": {"repository": "library/traefik", "tag": "v3.7.21"}\n'),
            'quoted keys in block style': TRAEFIK_PIN.replace('      repository:', "      'repository':").replace(
                '      tag:', '      "tag":'),
            'spaces before the colons': TRAEFIK_PIN.replace('image:', 'image :').replace('tag:', 'tag  :'),
            'an escaped key': TRAEFIK_PIN.replace('      tag:', '      "t\\x61g":'),
            'a tagged value': TRAEFIK_PIN.replace(values, '      tag: !!str v3.7.21\n'),
            'a complex key': TRAEFIK_PIN.replace(values, '      ? tag\n      : v3.7.21\n'),
            'the repository on the next line': TRAEFIK_PIN.replace('repository: library', 'repository:\n        library'),
            'an alias': TRAEFIK_PIN.replace(image, '    pinned: &traefik {repository: library/traefik, tag: v3.7.21}\n'
                                                   '    image: *traefik\n'),
            'a merge key': TRAEFIK_PIN.replace(image, '    replicas: 1\n    pinned: &traefik {tag: v3.7.21}\n'
                                                      '    image: {<<: *traefik, repository: library/traefik}\n'),
        }
        refused = {
            'a digest only': (TRAEFIK_PIN.replace(values, '      digest: sha256:' + 'a' * 64 + '\n'),
                              'expected a Traefik version in image.tag, found none'),
            'another image': (TRAEFIK_PIN.replace('library/traefik', 'example/proxy'), 'example/proxy is not a Traefik image'),
            'another image on the next line': (TRAEFIK_PIN.replace('repository: library/traefik', 'repository:\n        example/proxy'),
                                               'example/proxy is not a Traefik image'),
            'another image under a quoted key': (TRAEFIK_PIN.replace('repository: library/traefik', '"repository": "example/proxy"'),
                                                 'example/proxy is not a Traefik image'),
            'a key given twice': (TRAEFIK_PIN.replace('      tag:', '      tag: v3.7.15\n      tag:'), "found the key 'tag' twice"),
            'an image that is not a mapping': (TRAEFIK_PIN.replace(image, '    image: traefik:v3.7.21\n'), 'image must be a mapping'),
            'an empty image': (TRAEFIK_PIN.replace(image, '    image:\n'), 'image must be a mapping'),
            'a key the chart does not have': (TRAEFIK_PIN.replace('      tag:', '      name: traefik\n      tag:'),
                                              'keys this check does not read: name'),
            'a tag that is not a string': (TRAEFIK_PIN.replace(values, '      tag: 3.7\n'), 'image.tag must be a string'),
            'a tag that is not a version': (TRAEFIK_PIN.replace(values, '      tag: latest\n'), 'found "latest"'),
            'a tag with a line break': (TRAEFIK_PIN.replace(values, '      tag: |\n        v3.7.21\n'), 'found "v3.7.21\\n"'),
            # The chart pulls image.digest when it is set; the digest is checked against the tag's image.
            'two digests': (TRAEFIK_PIN.replace('      tag:', '      digest: sha256:' + 'c' * 64 + '\n      tag:'),
                            'image.tag and image.digest name different digests'),
            'a digest that is not one': (TRAEFIK_PIN.replace(TRAEFIK_DIGEST, 'latest'),
                                         'expected a sha256 image digest, found "latest"'),
            'a digest without the repository': (TRAEFIK_PIN.replace('      repository: library/traefik\n', ''),
                                                 'image.repository must be set to check the digest of image.tag'),
            'invalid YAML': (TRAEFIK_PIN.replace('      tag:', '      tag\t:'), 'is not valid YAML'),
            'no HelmChartConfig': (TRAEFIK_PIN.replace('kind: HelmChartConfig', 'kind: ConfigMap'), 'found none'),
            'two HelmChartConfigs': (TRAEFIK_PIN + '---\n' + TRAEFIK_PIN, 'found {"name": "traefik"'),
            # K3s applies every document in the file.
            'another document': (TRAEFIK_PIN + '\n---\napiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n'
                                 '    spec:\n      containers:\n      - image: traefik:v3.8.1\n',
                                 'the Deployment beside the HelmChartConfig has traefik:v3.8.1, and K3s applies it too'),
            'a document that is not a mapping': ('- image: traefik\n---\n' + TRAEFIK_PIN,
                                                 'the list beside the HelmChartConfig has image": "traefik"'),
            'an escaped image': (TRAEFIK_PIN + '\n---\nkind: Pod\nspec: {containers: [{"im\\u0061ge": "tr\\u0061efik"}]}\n',
                                 'the Pod beside the HelmChartConfig has image": "traefik"'),
            # The chart runs the containers of other values beside Traefik's own.
            'another Traefik container': (
                TRAEFIK_PIN + '    deployment:\n      additionalContainers:\n      - name: proxy\n'
                              '        image: docker.io/library/traefik:v3.8.1\n',
                'valuesContent outside image has docker.io/library/traefik:v3.8.1, and the chart can run it too'),
            'a Traefik init container without a tag': (
                unpinned + '    deployment: {initContainers: [{name: setup, image: traefik}]}\n',
                'valuesContent outside image has image": "traefik"'),
            # A HelmChartConfig applies only to the chart of the same name and namespace.
            'another namespace': (TRAEFIK_PIN.replace('namespace: kube-system', 'namespace: default'),
                                  'found {"name": "traefik", "namespace": "default"}'),
            'no namespace': (TRAEFIK_PIN.replace(', namespace: kube-system', ''), 'found {"name": "traefik"}'),
            'another chart': (TRAEFIK_PIN.replace('{name: traefik,', '{name: traefik-crd,'), 'found {"name": "traefik-crd"'),
            'values from a secret': (TRAEFIK_PIN.replace('spec:\n', 'spec:\n  valuesSecrets: [{name: traefik-values}]\n', 1),
                                     'spec has fields this check does not read: valuesSecrets'),
            'values that are not a string': (TRAEFIK_PIN.replace('valuesContent: |-', 'valuesContent:'),
                                             'valuesContent must be a string'),
            # The chart's image helper takes these over image, also when image is not set.
            'Traefik Hub': (TRAEFIK_PIN + '    hub: {token: traefik-hub-license}\n', 'hub can choose the chart\'s image'),
            'Traefik Hub without an image': (unpinned + '    hub: {enabled: true}\n', 'hub can choose the chart\'s image'),
            'OCI metadata': (TRAEFIK_PIN + '    oci_meta: {enabled: true}\n', 'oci_meta can choose the chart\'s image'),
            'Azure': (unpinned + '    global: {azure: {enabled: true}}\n', 'global.azure can choose the chart\'s image'),
            'another registry': (TRAEFIK_PIN.replace('      tag:', '      registry: ghcr.io\n      tag:'),
                                 'image.registry ghcr.io is not Docker Hub'),
        }
        not_pinned = {
            'no image values': unpinned,
            'a commented-out line': unpinned + '    # image: {repository: library/traefik, tag: v3.7.21}\n',
            'a trailing comment': unpinned + '    extra: {} # was {tag: v3.7.21}\n',
            'commented-out block lines': unpinned + '    #image:\n    #  tag: v3.7.21\n',
            # Helm reads these as keys of their own, not as the image's.
            'a dotted key': unpinned + '    image.tag: v3.7.21\n',
            'a tag outside image': unpinned + '    tag: v3.7.21\n',
            'other global values': unpinned + '    global: {checkNewVersion: false}\n',
            'another container': unpinned + '    deployment: {initContainers: [{name: setup, image: busybox:1.37}]}\n',
        }
        with tempfile.TemporaryDirectory() as directory:
            root = fixture_tree(Path(directory))
            path = root / 'runtime/config/traefik.yaml'

            def pinned(text):
                path.write_text(text)
                return [pin for pin in upstream_check.read_pins(root) if pin.component.name == 'Traefik']

            def traefik(text):
                return [(pin.version, pin.line) for pin in pinned(text)]
            for label, text in read.items():
                with self.subTest(label):
                    self.assertEqual([version for version, _ in traefik(text)], ['v3.7.21'])
            # The image whose digest is checked, as Docker Hub names it.
            for text, image, digest in [
                    (TRAEFIK_PIN, 'library/traefik', TRAEFIK_DIGEST),
                    (TRAEFIK_PIN.replace('library/traefik', 'traefik'), 'library/traefik', TRAEFIK_DIGEST),
                    (TRAEFIK_PIN.replace('library/traefik', 'docker.io/library/traefik'), 'library/traefik', TRAEFIK_DIGEST),
                    (read['Rancher\'s mirror'], 'rancher/mirrored-library-traefik', TRAEFIK_DIGEST),
                    (read['a digest of its own'], 'library/traefik', TRAEFIK_DIGEST),
                    (read['flow style'], '', '')]:
                with self.subTest(image=image, digest=digest):
                    self.assertEqual([(pin.image, pin.tag, pin.digest) for pin in pinned(text)],
                                     [(image, 'v3.7.21', digest)])
            for label, (text, message) in refused.items():
                with self.subTest(label), self.assertRaisesRegex(CheckError, re.escape(message)):
                    traefik(text)
            for label, text in not_pinned.items():
                with self.subTest(label):
                    self.assertEqual(traefik(text), [])
            # No other file may configure Traefik's chart or run another Traefik image.
            path.write_text(TRAEFIK_PIN)
            for name, text, found in [
                    ('api/internal/controlplane/machineconfig/templates/system/traefik-config.yaml', TRAEFIK_PIN,
                     'HelmChartConfig'),
                    ('runtime/manifests/traefik.json', '{"kind": "HelmChartConfig"}', 'HelmChartConfig'),
                    ('runtime/manifests/proxy.yaml', 'containers:\n- image: docker.io/library/traefik:v3.8.1\n',
                     'docker.io/library/traefik:v'),
                    ('api/internal/controlplane/machineconfig/ingress.go', 'const image = "traefik@sha256:abc"\n',
                     'traefik@sha256:'),
                    # K3s's mirror, and a tag that is no version.
                    ('runtime/manifests/mirror.yaml', '- image: rancher/mirrored-library-traefik:v3.7.15\n',
                     'rancher/mirrored-library-traefik:v3.7.15'),
                    ('runtime/manifests/latest.yaml', '- image: "traefik:latest"\n', 'traefik:latest'),
                    # Without a tag, which Kubernetes pulls as :latest, in any image field.
                    ('runtime/manifests/tagless.yaml', '- image: traefik\n', 'image: traefik'),
                    ('api/internal/controlplane/machineconfig/proxy.go', '\tImage: "docker.io/library/traefik",\n',
                     'Image: "docker.io/library/traefik"'),
                    ('runtime/manifests/proxy.json', '{"image":"rancher/mirrored-library-traefik"}',
                     'image":"rancher/mirrored-library-traefik"')]:
                with self.subTest(name):
                    other = root / name
                    other.parent.mkdir(parents=True, exist_ok=True)
                    other.write_text(text)
                    with self.assertRaisesRegex(CheckError, re.escape(f'{name} has {found}')):
                        upstream_check.read_pins(root)
                    other.unlink()
            # Words such as Traefik's CRD group, or its service's host name and port, are not an image.
            other = root / 'api/internal/controlplane/machineconfig/ingress.go'
            other.write_text('apiVersion: traefik.io/v1alpha1\nkind: IngressRoute\n'
                             'const api = "http://traefik.kube-system.svc.cluster.local:8080"\n'
                             '- image: traefik/whoami\n')
            self.assertEqual(len(traefik(TRAEFIK_PIN)), 1)
            other.unlink()
            # In a checkout only tracked files count, not caches or build output.
            if shutil.which('git'):
                subprocess.run(['git', 'init', '-q', str(root)], check=True)
                subprocess.run(['git', '-C', str(root), 'add', '-A'], check=True)
                cache = root / 'runtime/tests/__pycache__/test_bootstrap.pyc'
                cache.parent.mkdir(parents=True, exist_ok=True)
                cache.write_bytes(b'image: traefik:v3.8.1')
                self.assertEqual(len(traefik(TRAEFIK_PIN)), 1)
                subprocess.run(['git', '-C', str(root), 'add', '-f', str(cache)], check=True)
                with self.assertRaisesRegex(CheckError, 'test_bootstrap.pyc has traefik:v'):
                    traefik(TRAEFIK_PIN)
                subprocess.run(['git', '-C', str(root), 'rm', '-q', '--cached', str(cache)], check=True)
                cache.unlink()
            # The line is the tag's, also where a merge key brings it.
            self.assertEqual(traefik(read['a merge key']), [('v3.7.21', 7)])
            # Values in a quoted string have no lines of their own: the tag is placed at valuesContent.
            self.assertEqual(traefik(TRAEFIK_PIN.split('  valuesContent: |-\n')[0]
                                     + '  valuesContent: "\\n\\nimage:\\n  tag: v3.7.21\\n"\n'), [('v3.7.21', 5)])
            # Comments do not move it, and a # inside quotes is no comment.
            self.assertEqual(traefik(TRAEFIK_PIN.replace('    image:\n', '    # The pinned Traefik.\n    image: # see below\n')
                                     .replace('    service:', '    note: "a # b, {tag: v3.7.20}"\n    service:')),
                             [('v3.7.21', 9)])

class VersionTests(unittest.TestCase):
    def test_order(self):
        for left, right, expected in [
                ('v1.37.2+k3s1', 'v1.37.3+k3s1', -1), ('v1.37.2+k3s1', 'v1.37.2+k3s2', -1),
                ('v1.37.10+k3s1', 'v1.37.9+k3s1', 1), ('1.35.0-rc1', '1.35.0', -1),
                ('1.35.0-rc.2', '1.35.0-rc.10', -1), ('v1.35.3+k3s1', '1.35.3', 0),
                ('release-20261102.0', 'release-20261207.2', -1), ('2026.10.7', '2026.9.0', 1),
                ('v3.7', 'v3.7.0', 0)]:
            with self.subTest(left=left, right=right):
                self.assertEqual(upstream_check.compare(parse_version(left), parse_version(right)), expected)
        self.assertIsNone(parse_version('latest'))

    def test_ranges_as_upstream_writes_them(self):
        for version, range_, expected in [
                ('3.7.15', '>= v3.7.0, <= v3.7.20', True),
                ('v3.7.21', '>= v3.7.0, <= v3.7.20', False),
                ('3.7.15', '>= v3.8.0-rc.1, <= v3.8.0', False),
                ('v1.37.2+k3s1', '<=v1.35.2+k3s1', False),
                ('v1.35.2+k3s1', '<=v1.35.2+k3s1', True),
                ('v1.35.2+k3s2', '<=v1.35.2+k3s1', False),
                ('v1.35.2+k3s1', '>= 1.35.0-rc1, < 1.35.3', True),
                ('v1.35.3+k3s1', '>= 1.35.0-rc1, < 1.35.3', False),
                ('v1.26.7+k3s1', '<  v1.26.8+k3s1', True),
                ('v0.2.0', '< v0.35.0 >= v0.1.0', True),
                ('v1.8.4', '>= 0.0.17 <=1.8.4', True),
                ('v1.10.1', '>= 0.0.17 <=1.8.4', False),
                ('2026.10.7', '<=2023.3.0', False),
                ('3.7.15', '> 0', True),
                ('3.7.15', '= 3.7.15', True),
                # Old advisories list upper bounds without operators.
                ('v1.37.2+k3s1', '<= v1.19.12+k3s1, v1.20.8+k3s1, v1.21.2+k3s1', False),
                ('v1.20.1+k3s1', '<= v1.19.12+k3s1, v1.20.8+k3s1, v1.21.2+k3s1', None),
                # Anything but versions in such a list makes it unreadable.
                ('3.7.21', '<= v3.7.20 || <= *', None),
                ('3.7.21', '<= v3.7.20, *', None),
                ('3.7.21', '< v3.7.20, v3.6.9 latest', None),
                ('v1.37.2+k3s1', '>= v1.2 or so', None),
                ('v1.37.2+k3s1', '', None),
                # Free text, most likely for an issue with no fix yet, is not read as "not covered".
                ('3.7.15', 'v3.0.0 and later', None),
                ('3.7.15', 'since v3.0.0', None),
                ('3.7.15', 'v3.0.0, v3.1.0', None),
                ('3.7.15', '\u2265 v3.0.0', True),
                ('3.7.21', '\u2265 v3.0.0, \u2264 v3.7.20', False),
                # A commit pseudo-version cannot be ordered against a release named by date.
                ('2026.12.0', '< 0.0.0-20230313153246-f686da832f85', None),
                ('2023.2.0', '< 0.0.0-20230313153246-f686da832f85', None)]:
            with self.subTest(version=version, range=range_):
                self.assertIs(upstream_check.in_range(parse_version(version), range_), expected)


    def test_every_bundled_component_must_be_read(self):
        fake = FakeUpstream()
        k3s = next(pin for pin in upstream_check.read_pins(TREE) if pin.component.name == 'K3s')
        self.assertEqual(sorted(pin.label for pin in upstream_check.bundled_pins(fake, k3s, False)),
                         ['CoreDNS 1.14.7', 'Traefik 3.7.15', 'local-path-provisioner v0.0.37', 'metrics-server v0.9.0'])
        listed = fake.image_list
        for label, text, traefik_pinned, message in [
                ('a renamed image', listed.replace('mirrored-coredns-coredns', 'hardened-coredns'), False,
                 'one CoreDNS image .* found none'),
                ('an unreadable tag', listed.replace('metrics-server:v0.9.0', 'metrics-server:latest'), False,
                 'one metrics-server image .* found latest'),
                ('two tags', listed + 'docker.io/rancher/local-path-provisioner:v0.0.38\n', False,
                 'one local-path-provisioner image .* found v0.0.37, v0.0.38'),
                ('no Traefik', listed.replace('mirrored-library-traefik', 'mirrored-library-proxy'), False,
                 'one Traefik image .* found none'),
                ('an empty list beside a Traefik pin', '', True, 'found none')]:
            with self.subTest(label), self.assertRaisesRegex(CheckError, message):
                fake.image_list = text
                upstream_check.bundled_pins(fake, k3s, traefik_pinned)
        # A Traefik pin needs no Traefik image, and the same image listed twice is one pin.
        fake.image_list = listed.replace('docker.io/rancher/mirrored-library-traefik:3.7.15\n', '') \
            + 'docker.io/rancher/mirrored-coredns-coredns:1.14.7\n'
        self.assertEqual(sorted(pin.label for pin in upstream_check.bundled_pins(fake, k3s, True)),
                         ['CoreDNS 1.14.7', 'local-path-provisioner v0.0.37', 'metrics-server v0.9.0'])

    def test_flux_components_are_read_from_the_bootstrap(self):
        with tempfile.TemporaryDirectory() as directory:
            root = fixture_tree(Path(directory))
            bootstrap = root / upstream_check.BOOTSTRAP
            original = bootstrap.read_text()
            line = "FLUX_COMPONENTS='source-controller,kustomize-controller'\n"
            self.assertIn(line, original)

            def components(value):
                return original.replace(line, f"FLUX_COMPONENTS='{value}'\n")
            for label, text, expected in [
                    ('the fixture', original, ['source-controller', 'kustomize-controller']),
                    ('one controller', components('source-controller'), ['source-controller']),
                    ('a name given twice', components('source-controller,source-controller'), ['source-controller']),
                    ('a comment', original + "# FLUX_COMPONENTS='notification-controller'\n",
                     ['source-controller', 'kustomize-controller']),
                    ('a comment after it', original.replace(line, line.replace('\n', '\t# see apply_flux\n')),
                     ['source-controller', 'kustomize-controller'])]:
                with self.subTest(label):
                    bootstrap.write_text(text)
                    self.assertEqual(upstream_check.flux_controllers(root), expected)
            for label, text, message in [
                    ('none', original.replace(line, ''), 'expected one FLUX_COMPONENTS list, found none'),
                    ('two', original + "FLUX_COMPONENTS='notification-controller'\n",
                     'found source-controller,kustomize-controller, notification-controller'),
                    ('double quotes', original.replace(line, line.replace("'", '"')), 'found none'),
                    ('an empty list', components(''), 'cannot read: ""'),
                    ('an empty name', components('source-controller,'), 'cannot read: ""'),
                    ('a space', components('source-controller, kustomize-controller'), 'cannot read: " kustomize-controller"'),
                    ('a variable', components('$EXTRA'), 'cannot read: "$EXTRA"')]:
                with self.subTest(label), self.assertRaisesRegex(CheckError, re.escape(message)):
                    bootstrap.write_text(text)
                    upstream_check.flux_controllers(root)

    def test_the_bootstraps_flux_overlay_cannot_change_an_image(self):
        with tempfile.TemporaryDirectory() as directory:
            root = fixture_tree(Path(directory))
            overlay = root / upstream_check.FLUX_OVERLAY
            upstream_check.check_flux_overlay(root)
            image = FLUX_OVERLAY + ('- target:\n    kind: Deployment\n    name: source-controller\n  patch: |\n'
                                    '    - op: replace\n      path: /spec/template/spec/containers/0/image\n'
                                    '      value: ghcr.io/fluxcd/source-controller:v1.9.0\n')
            for label, text, files, message in [
                    ('a JSON patch of the image', image, {}, 'a patch may change an image'),
                    ('a patch file', FLUX_OVERLAY + '- path: image.yaml\n',
                     {'image.yaml': 'kind: Deployment\nmetadata: {name: source-controller}\nspec:\n  template:\n'
                                    '    spec:\n      containers:\n      - name: manager\n        image: x/y:v9\n'},
                     'a patch may change an image'),
                    ('images', FLUX_OVERLAY + 'images:\n- name: fluxcd/source-controller\n  newTag: v1.9.0\n', {},
                     'sets images, which this check does not read'),
                    # apply_flux exports Flux's manifests to flux.yaml; another file would be applied instead.
                    ('another export', FLUX_OVERLAY.replace('- flux.yaml\n', '- old-flux.yaml\n'), {},
                     'expected resources [flux.yaml], which apply_flux exports, found ["old-flux.yaml"]'),
                    ('another resource', FLUX_OVERLAY.replace('- flux.yaml\n', '- flux.yaml\n- extra.yaml\n'), {},
                     'found ["flux.yaml", "extra.yaml"]')]:
                with self.subTest(label), self.assertRaisesRegex(CheckError, re.escape(message)):
                    for name, body in files.items():
                        (overlay / name).write_text(body)
                    (overlay / 'kustomization.yaml').write_text(text)
                    check(FakeUpstream(root), root)
            (overlay / 'kustomization.yaml').write_text(FLUX_OVERLAY)
            # Nor may another file that reaches machines name a Flux image, as for Traefik.
            for name, text, found in [
                    ('runtime/manifests/source.yaml', '- image: ghcr.io/fluxcd/source-controller:v1.9.0\n',
                     'ghcr.io/fluxcd/source-controller:v1.9.0'),
                    ('api/internal/controlplane/machineconfig/templates/system/helm.yaml',
                     'image: "fluxcd/helm-controller:v1.4.0"\n', 'fluxcd/helm-controller:v1.4.0'),
                    ('runtime/lib/mirror.sh', f'image=registry.example/kustomize-controller@{UPGRADE_DIGEST}\n',
                     'registry.example/kustomize-controller@sha256:'),
                    # Without a tag, which Kubernetes pulls as :latest, in any image field.
                    ('runtime/manifests/tagless.yaml', '- image: ghcr.io/fluxcd/source-controller\n',
                     'image: ghcr.io/fluxcd/source-controller'),
                    ('runtime/lib/flux.toml', 'image = "kustomize-controller"  # mirrored\n',
                     'image = "kustomize-controller"')]:
                with self.subTest(name):
                    other = root / name
                    other.parent.mkdir(parents=True, exist_ok=True)
                    other.write_text(text)
                    with self.assertRaisesRegex(CheckError, re.escape(f'{name} has {found}; ')):
                        upstream_check.check_flux_overlay(root)
                    other.unlink()
            # Names of the controllers that are not an image, as the scrape and rollout settings write them.
            other = root / 'runtime/lib/flux.sh'
            other.write_text('kube rollout status deployment/source-controller\nname: kustomize-controller\n'
                             "regex: '(source-controller|kustomize-controller)'\n"
                             'controllers: {"source-controller": "ready"}\n')
            upstream_check.check_flux_overlay(root)

    def test_every_release_page_is_read(self):
        fake, read = FakeUpstream(), []
        original = fake.json

        def json(url, pages=upstream_check.MAX_PAGES):
            if urlsplit(url).path.endswith('/releases'):
                read.append(pages)
            return original(url, pages)
        fake.json = json
        check(fake)
        self.assertTrue(read)
        self.assertEqual(set(read), {upstream_check.MAX_PAGES})

    def test_every_flux_controller_must_be_read(self):
        flux = next(pin for pin in upstream_check.read_pins(TREE) if pin.component.name == 'Flux')
        base = 'manifests/bases/source-controller/'
        # As Flux v2.10.1's base: a patch file that adds arguments, and labels.
        files = {
            'patch.yaml': '- op: add\n  path: /spec/template/spec/containers/0/args/0\n  value: --events-addr=http://x/\n'
                          '- op: add\n  path: /spec/template/spec/serviceAccountName\n  value: source-controller\n',
            'labels.yaml': 'apiVersion: builtin\nkind: LabelTransformer\nmetadata: {name: labels}\n'
                           'labels: {app.kubernetes.io/part-of: flux}\nfieldSpecs:\n- {path: metadata/labels, create: true}\n'}

        class Manifests(FakeUpstream):
            def __init__(self, text, files, module):
                super().__init__()
                self.text, self.files, self.module = text, files, module

            def file(self, repository, ref, path):
                self.requests.append(path)
                if path == 'go.mod':
                    # The controller's own, at the release that Flux deploys.
                    if (repository, ref) not in {('fluxcd/source-controller', 'v1.10.1'), ('fluxcd/source-controller', 'v2.3.1')}:
                        raise AssertionError(f'unexpected file {repository}@{ref}:{path}')
                    return self.module
                if path == base + 'kustomization.yaml':
                    return self.text
                return self.files[path.removeprefix(base)]

        def resource(tag, kind):
            return f'- https://github.com/fluxcd/source-controller/releases/download/{tag}/source-controller.{kind}.yaml\n'

        def pins(text, files=files, module='module github.com/fluxcd/source-controller\n'):
            fake = Manifests(text, files, module)
            found = upstream_check.controller_pins(fake, flux, ['source-controller'])
            self.assertEqual(fake.requests[0], base + 'kustomization.yaml')
            return [(pin.label, pin.modules) for pin in found]
        crds, deployment = resource('v1.10.2', 'crds'), resource('v1.10.1', 'deployment')
        kustomization = ('resources:\n' + crds + deployment + '- account.yaml\ntransformers:\n- labels.yaml\npatches:\n'
                         '- target: {kind: Deployment, name: source-controller}\n  path: patch.yaml\n')
        # The Deployment's release is the controller's; the CRDs' does not count.
        self.assertEqual(pins(kustomization), [('source-controller v1.10.1', ('github.com/fluxcd/source-controller',))])
        # A controller's module path from v2 on ends in its major version.
        self.assertEqual(pins(kustomization.replace('v1.10.1', 'v2.3.1'), module='module github.com/fluxcd/source-controller/v2\n'),
                         [('source-controller v2.3.1', ('github.com/fluxcd/source-controller/v2',))])
        image = '- op: replace\n  path: /spec/template/spec/containers/0/image\n  value: ghcr.io/fluxcd/source-controller:v1.9.0\n'
        for label, text, changed, module, message in [
                ('CRDs only', 'resources:\n' + crds, {}, None,
                 'does not deploy one source-controller release with a version, found none'),
                ('two Deployments', 'resources:\n' + deployment + resource('v1.10.2', 'deployment'), {}, None,
                 'found v1.10.1, v1.10.2'),
                ('an unreadable release', 'resources:\n' + resource('vnext', 'deployment'), {}, None, 'found vnext'),
                ('another controller\'s Deployment',
                 'resources:\n' + deployment.replace('/source-controller/', '/helm-controller/'), {}, None, 'found none'),
                ('an image override', kustomization + 'images:\n- name: fluxcd/source-controller\n  newTag: v1.9.0\n', {}, None,
                 'sets images, which this check does not read'),
                ('replacements', kustomization + 'replacements: []\n', {}, None, 'sets replacements'),
                # Kustomize changes the image through a patch as well.
                ('a patch file that sets the image', kustomization, {'patch.yaml': image}, None, 'a patch may change an image'),
                ('an inline patch that sets the image', kustomization + '- target: {kind: Deployment}\n  patch: |\n'
                 + ''.join('    ' + line + '\n' for line in image.splitlines()), {}, None, 'a patch may change an image'),
                ('a strategic merge patch', kustomization, {'patch.yaml': 'spec:\n  template:\n    spec:\n      containers:\n'
                                                                          '      - {name: manager, image: x/y:v9}\n'},
                 None, 'a patch may change an image'),
                ('a copied container', kustomization, {'patch.yaml': '- op: copy\n  from: /spec/template/spec/initContainers/0\n'
                                                                     '  path: /spec/template/spec/containers/0\n'},
                 None, 'a patch may change an image'),
                ('another transformer', kustomization, {'labels.yaml': 'apiVersion: builtin\nkind: ImageTagTransformer\n'},
                 None, 'transformer labels.yaml is not a LabelTransformer'),
                # A label transformer writes its labels wherever its fieldSpecs say.
                ('labels written into containers', kustomization,
                 {'labels.yaml': 'kind: LabelTransformer\nlabels: {image: "x/y:v9"}\n'
                                 'fieldSpecs:\n- {kind: Deployment, path: "spec/template/spec/containers[]"}\n'},
                 None, 'transformer labels.yaml is not a LabelTransformer of labels only'),
                ('a label transformer without fieldSpecs', kustomization,
                 {'labels.yaml': 'kind: LabelTransformer\nlabels: {a: b}\n'}, None, 'is not a LabelTransformer of labels only'),
                # Escapes are decoded before the patch is read.
                ('an escaped JSON patch path', kustomization,
                 {'patch.yaml': '- op: replace\n  path: "/spec/template/spec/containers/0/\\u0069mage"\n  value: x/y:v9\n'},
                 None, 'a patch may change an image'),
                ('an escaped key', kustomization,
                 {'patch.yaml': 'spec:\n  template:\n    spec:\n      containers:\n      - {name: manager, "im\\u0061ge": x/y:v9}\n'},
                 None, 'a patch may change an image'),
                ('patch options', kustomization.replace('  path: patch.yaml', '  path: patch.yaml\n  options: {allowNameChange: true}'),
                 {}, None, 'unexpected patch'),
                ('a file elsewhere', kustomization.replace('path: patch.yaml', 'path: ../patch.yaml'), {}, None,
                 'names "../patch.yaml", which this check does not read'),
                ('a patch and a path', kustomization.replace('path: patch.yaml', 'path: patch.yaml\n  patch: "[]"'), {}, None,
                 'unexpected patch'),
                ('no resources', 'kind: Kustomization\n', {}, None, 'expected a kustomization with resources'),
                ('not YAML', 'resources: [\n', {}, None, 'is not valid YAML'),
                # The module path must be the release's, as Go requires.
                ('a v2 path for a v1 release', kustomization, {}, 'module github.com/fluxcd/source-controller/v2\n',
                 'declares module github.com/fluxcd/source-controller/v2, which is not the path of a v1 release'),
                ('no module path', kustomization, {}, 'go 1.25.0\n', 'go.mod: expected one module path, found none')]:
            with self.subTest(label), self.assertRaisesRegex(CheckError, re.escape(message)):
                pins(text, dict(files, **changed), module or 'module github.com/fluxcd/source-controller\n')


class CheckTests(unittest.TestCase):
    def setUp(self):
        self.fake = FakeUpstream()
        self.result = check(self.fake)
        self.k3s = next(pin for pin in self.result.pins if pin.component.name == 'K3s')

    def test_advisories_cover_bundled_traefik_at_the_k3s_pin(self):
        covered = {(f.pin.label, f.advisory.ghsa) for f in self.result.findings if f.readable}
        self.assertEqual(covered, {('Traefik 3.7.15', 'GHSA-aaaa-traefik')})
        finding = next(f for f in self.result.findings if f.readable)
        self.assertEqual((finding.pin.path, finding.pin.line), (self.k3s.path, self.k3s.line))
        self.assertEqual([entry[:3] for entry in finding.ranges],
                         [('github.com/traefik/traefik/v3', '>= v3.7.0, <= v3.7.20', 'v3.7.21')])

    def test_advisories_filed_under_an_earlier_majors_module_are_read(self):
        # As GHSA-6mxq-jr92-3h2r: a v3 range only under the path without /v3.
        self.fake.database.append(advisory('GHSA-hhhh-traefik', 'medium', [
            ('github.com/traefik/traefik', '>= 3.7.0, < 3.7.16', '3.7.16')]))
        self.fake.database.append(advisory('GHSA-iiii-traefik', 'medium', [
            ('github.com/traefik/traefik/v2', '>= 2.0.0, < 2.11.99', '2.11.99')]))
        found = {(f.pin.label, f.advisory.ghsa, f.readable) for f in check(self.fake).findings}
        self.assertIn(('Traefik 3.7.15', 'GHSA-hhhh-traefik', True), found)
        self.assertNotIn('GHSA-iiii-traefik', {ghsa for _, ghsa, _ in found})
        affects = {module for url in self.fake.requests if urlsplit(url).path == '/advisories'
                   for module in parse_qs(urlsplit(url).query)['affects'][0].split(',')}
        self.assertLessEqual({'github.com/traefik/traefik', 'github.com/traefik/traefik/v2',
                              'github.com/traefik/traefik/v3'}, affects)
        self.assertNotIn('github.com/traefik/traefik/v4', affects)

    def test_releases_that_cannot_be_read_are_not_taken_for_no_update(self):
        line = 'v%d.%d' % parse_version(self.k3s.version).numbers[:2]

        class Upstream(FakeUpstream):
            def __init__(self, channels=None, releases=None):
                super().__init__()
                self.channels, self.releases_override = channels, releases or {}

            def json(self, url, pages=upstream_check.MAX_PAGES):
                if url == upstream_check.K3S_CHANNELS and self.channels is not None:
                    return {'data': self.channels}
                path = urlsplit(url).path
                if path.endswith('/releases') and path.split('/', 2)[2].rsplit('/', 1)[0] in self.releases_override:
                    return self.releases_override[path.split('/', 2)[2].rsplit('/', 1)[0]]
                return super().json(url, pages)
        for label, fake, message in [
                ('no channel for the pinned line', Upstream([{'name': 'stable', 'latest': 'v99.1.0+k3s1'}]),
                 f'has no {line} release channel'),
                ('no stable channel', Upstream([{'name': line, 'latest': self.k3s.version}]), 'has no stable release channel'),
                ('an unreadable stable channel', Upstream([{'name': line, 'latest': self.k3s.version},
                                                           {'name': 'stable', 'latest': 'next'}]),
                 'has no stable release channel'),
                ('no readable release', Upstream(releases={'cloudflare/cloudflared': [release('nightly')]}),
                 'cloudflare/cloudflared lists no release with a version'),
                # Answers of another shape than GitHub's lists.
                ('an error object for releases', Upstream(releases={'cloudflare/cloudflared': {'message': 'Not Found'}}),
                 '/repos/cloudflare/cloudflared/releases?per_page=100: expected a list of objects, found {"message"'),
                ('a release that is not an object', Upstream(releases={'cloudflare/cloudflared': ['2026.10.7']}),
                 'expected a list of objects, found ["2026.10.7"]'),
                ('a tag that is not text', Upstream(releases={'cloudflare/cloudflared': [{'tag_name': 2026}]}),
                 'cloudflare/cloudflared release: expected text, found 2026'),
                # It could be the newest.
                ('a release without a tag', Upstream(releases={'cloudflare/cloudflared': [release('2026.10.7'), {'tag_name': None}]}),
                 'releases?per_page=100: a release has no tag_name'),
                ('channels that are not a list', Upstream({'stable': 'v99.1.0+k3s1'}),
                 f'{upstream_check.K3S_CHANNELS}: expected a list of objects'),
                ('a channel that is not text', Upstream([{'name': line, 'latest': 1}]),
                 f'{upstream_check.K3S_CHANNELS}: expected text, found 1')]:
            with self.subTest(label):
                result = check(fake)
                self.assertIn(message, result.updates_error)
                # The advisories still stand.
                self.assertEqual({f.advisory.ghsa for f in result.findings if f.readable}, {'GHSA-aaaa-traefik'})

    def test_advisories_of_another_shape_stop_the_check(self):
        traefik = self.fake.repository_advisories['traefik/traefik']
        for label, answer, message in [
                ('an error object', {'message': 'Not Found'}, 'security-advisories?state=published&per_page=100: '
                                                              'expected a list of objects'),
                ('no GHSA ID', [dict(traefik[0], ghsa_id=None)], 'an advisory has no ghsa_id'),
                ('entries that are not a list', [dict(traefik[0], vulnerabilities='all')], 'GHSA-aaaa-traefik: unexpected vulnerabilities'),
                ('a package that is not an object', [dict(traefik[0], vulnerabilities=[{'package': 'traefik'}])],
                 'GHSA-aaaa-traefik: unexpected vulnerabilities'),
                ('a range that is not text', [dict(traefik[0], vulnerabilities=[{'package': {'name': 'traefik'},
                                                                                 'vulnerable_version_range': ['< 3.7.16']}])],
                 'GHSA-aaaa-traefik: expected text')]:
            with self.subTest(label), self.assertRaisesRegex(CheckError, re.escape(message)):
                self.fake.repository_advisories['traefik/traefik'] = answer
                check(self.fake)
        # A score of another shape only loses the score.
        for severities in (None, 'high', {'cvss_v3': 'high'}, {'cvss_v3': {'score': 'high'}}):
            with self.subTest(severities=severities):
                self.fake.repository_advisories['traefik/traefik'] = [dict(traefik[0], cvss_severities=severities)]
                finding = next(f for f in check(self.fake).findings if f.advisory.ghsa == 'GHSA-aaaa-traefik')
                self.assertIsNone(finding.advisory.score)

    def test_an_advisory_that_names_no_package_is_reported(self):
        traefik = self.fake.repository_advisories['traefik/traefik']
        for vulnerabilities in (None, []):
            with self.subTest(vulnerabilities=vulnerabilities):
                self.fake.repository_advisories['traefik/traefik'] = [dict(traefik[0], vulnerabilities=vulnerabilities)]
                found = {(f.pin.label, f.advisory.ghsa, f.readable) for f in check(self.fake).findings}
                # Its own repository's component, at a version nobody can tell.
                self.assertIn(('Traefik 3.7.15', 'GHSA-aaaa-traefik', False), found)
                self.assertEqual({label for label, ghsa, _ in found if ghsa == 'GHSA-aaaa-traefik'}, {'Traefik 3.7.15'})
        # The reviewed database's entries decide when they can be read.
        self.fake.database.append(advisory('GHSA-aaaa-traefik', 'high', [('github.com/traefik/traefik/v3', '< 3.7.0', '3.7.0')]))
        self.assertNotIn('GHSA-aaaa-traefik', {f.advisory.ghsa for f in check(self.fake).findings})
        # One from the reviewed database is the module's that it was asked for.
        for vulnerabilities in (None, []):
            with self.subTest(database=vulnerabilities):
                fake = FakeUpstream()
                fake.database_for['github.com/coredns/coredns'] = [
                    dict(advisory('GHSA-nnnn-coredns', 'high', []), vulnerabilities=vulnerabilities)]
                found = {(f.pin.label, f.readable) for f in check(fake).findings if f.advisory.ghsa == 'GHSA-nnnn-coredns'}
                self.assertEqual(found, {('CoreDNS 1.14.7', False)})

    def test_a_controllers_declared_module_path_is_read(self):
        # As source-watcher v2.3.1, which Flux v2.10.1 can install: its module
        # path ends in /v2, and a range may be filed under the path without it.
        with tempfile.TemporaryDirectory() as directory:
            root = fixture_tree(Path(directory))
            bootstrap = root / upstream_check.BOOTSTRAP
            bootstrap.write_text(bootstrap.read_text().replace("kustomize-controller'", "kustomize-controller,source-watcher'"))
            fake = FakeUpstream(root)
            fake.controllers['source-watcher'] = 'v2.3.1'
            fake.go_modules['source-watcher'] = 'github.com/fluxcd/source-watcher/v2'
            fake.repository_advisories['fluxcd/source-watcher'] = [advisory('GHSA-llll-watcher', 'high', [
                ('github.com/fluxcd/source-watcher/v2', '< 2.3.2', '2.3.2')])]
            fake.database.append(advisory('GHSA-mmmm-watcher', 'medium', [
                ('github.com/fluxcd/source-watcher', '>= 2.0.0, < 2.3.5', '2.3.5')]))
            found = {(f.pin.label, f.advisory.ghsa, f.readable) for f in check(fake, root).findings}
        self.assertLessEqual({('source-watcher v2.3.1', 'GHSA-llll-watcher', True),
                              ('source-watcher v2.3.1', 'GHSA-mmmm-watcher', True)}, found)
        affects = {parse_qs(urlsplit(url).query)['affects'][0] for url in fake.requests if urlsplit(url).path == '/advisories'}
        self.assertLessEqual({'github.com/fluxcd/source-watcher', 'github.com/fluxcd/source-watcher/v2'}, affects)

    def test_an_unreadable_range_is_reported_not_skipped(self):
        unreadable = [(f.pin.label, f.advisory.ghsa) for f in self.result.findings if not f.readable]
        self.assertEqual(unreadable, [('CoreDNS 1.14.7', 'GHSA-ffff-coredns')])

    def test_reports(self):
        report = upstream_check.markdown(self.result)
        self.assertIn('| Traefik | `3.7.15` | `runtime/bootstrap-livepeer.sh:%d` (bundled with K3s %s) | 1 (1 high) | - |'
                      % (self.k3s.line, self.k3s.version), report)
        self.assertIn('GHSA-ffff-coredns', report.split('could not be read')[1])
        self.assertNotIn('klipper', report)
        self.assertNotIn('pause', report)

        document = upstream_check.sarif(self.result)
        results = document['runs'][0]['results']
        self.assertEqual(sorted((r['ruleId'], r['level']) for r in results),
                         [('GHSA-aaaa-traefik/traefik', 'error'), ('GHSA-ffff-coredns/coredns', 'warning')])
        traefik = next(r for r in results if r['ruleId'] == 'GHSA-aaaa-traefik/traefik')
        location = traefik['locations'][0]['physicalLocation']
        self.assertEqual((location['artifactLocation']['uri'], location['region']['startLine']),
                         (self.k3s.path, self.k3s.line))
        rules = {rule['id']: rule for rule in document['runs'][0]['tool']['driver']['rules']}
        self.assertEqual(rules['GHSA-aaaa-traefik/traefik']['properties']['security-severity'], '8.7')
        self.assertEqual(rules['GHSA-aaaa-traefik/traefik']['shortDescription']['text'], 'Traefik: GHSA-aaaa-traefik summary')
        self.assertEqual(rules['GHSA-ffff-coredns/coredns']['properties']['security-severity'], '2.0')

    def test_components_on_one_line_are_told_apart_in_code_scanning(self):
        # As GHSA-f4p5-x4vc-mh4v: one advisory covers both Flux controllers,
        # which share the Flux pin's line.
        self.fake.database.append(advisory('GHSA-jjjj-flux', 'high', [
            ('github.com/fluxcd/source-controller', '< 1.10.2', '1.10.2'),
            ('github.com/fluxcd/kustomize-controller', '< 1.10.2', '1.10.2')]))
        self.fake.database.append(advisory('GHSA-kkkk-suc', 'low', [
            ('github.com/rancher/system-upgrade-controller', '< 0.21.1', '0.21.1')]))
        results = upstream_check.sarif(check(self.fake))['runs'][0]['results']
        found = sorted((r['ruleId'], r['locations'][0]['physicalLocation']['region']['startLine'])
                       for r in results if not r['ruleId'].startswith(('GHSA-aaaa', 'GHSA-ffff')))
        flux = next(pin.line for pin in self.result.pins if pin.component.name == 'Flux')
        suc = next(pin.line for pin in self.result.pins if pin.component.name == 'System Upgrade Controller')
        self.assertEqual(found, [('GHSA-jjjj-flux/kustomize-controller', flux), ('GHSA-jjjj-flux/source-controller', flux),
                                 ('GHSA-kkkk-suc/system-upgrade-controller', suc)])

    def test_updates(self):
        found = {(u.component.name, u.version, u.review) for u in self.result.updates}
        k3s_patch = self.k3s.version.replace('+k3s1', '+k3s2')
        self.assertEqual(found, {('K3s', k3s_patch, False), ('K3s', 'v99.1.0+k3s1', True),
                                 ('Flux', 'v2.10.1', False), ('Flux', 'v2.11.0', True),
                                 ('gVisor', 'release-20991231.0', False)})
        text = upstream_check.updates_markdown(self.result)
        # The upgrade image's release must match the bootstrap's, or the API's build fails.
        self.assertIn(f'| K3s | `{self.k3s.version}` | `{k3s_patch}` | - | patch | `runtime/bootstrap-livepeer.sh`, '
                      '`runtime/config/k3s-upgrade-image`, `runtime/tests/test_bootstrap.py` |', text)
        self.assertIn('| gVisor | ', text)
        self.assertIn('| release |', text.split('| gVisor |')[1].splitlines()[0])
        self.assertEqual(upstream_check.updates_markdown(upstream_check.Result([])), '')

    def test_exit_status_and_outputs(self):
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            stderr = io.StringIO()
            with tool(self.fake), contextlib.redirect_stderr(stderr):
                status = upstream_check.main(['--summary', str(directory / 'summary.md'),
                                              '--sarif', str(directory / 'out.sarif'),
                                              '--updates', str(directory / 'updates.md')])
            self.assertEqual(status, 1)
            self.assertIn('Traefik 3.7.15: covered by GHSA-aaaa-traefik', stderr.getvalue())
            self.assertIn('## Upstream components', (directory / 'summary.md').read_text())
            self.assertEqual(json.loads((directory / 'out.sarif').read_text())['version'], '2.1.0')
            self.assertIn('| Flux |', (directory / 'updates.md').read_text())

            class Failing(FakeUpstream):
                def json(self, url, pages=0):
                    raise CheckError(url + ': HTTP 403 rate limit exceeded')
            stderr = io.StringIO()
            with tool(Failing()), contextlib.redirect_stderr(stderr):
                self.assertEqual(upstream_check.main(['--sarif', str(directory / 'none.sarif')]), 2)
            self.assertIn('HTTP 403', stderr.getvalue())
            self.assertFalse((directory / 'none.sarif').exists())

            # When only the releases cannot be read, the advisories are still written.
            class NoReleases(FakeUpstream):
                def json(self, url, pages=upstream_check.MAX_PAGES):
                    if url == upstream_check.K3S_CHANNELS:
                        raise CheckError(url + ': timed out')
                    return super().json(url, pages)
            stderr = io.StringIO()
            with tool(NoReleases()), contextlib.redirect_stderr(stderr):
                status = upstream_check.main(['--summary', str(directory / 'partial.md'),
                                              '--sarif', str(directory / 'partial.sarif'),
                                              '--updates', str(directory / 'partial-updates.md')])
            self.assertEqual(status, 2)
            self.assertIn('Traefik 3.7.15: covered by GHSA-aaaa-traefik', stderr.getvalue())
            self.assertIn('newer releases could not be read: ' + upstream_check.K3S_CHANNELS, stderr.getvalue())
            self.assertIn('GHSA-aaaa-traefik/traefik', {result['ruleId'] for result in json.loads(
                (directory / 'partial.sarif').read_text())['runs'][0]['results']})
            self.assertFalse((directory / 'partial-updates.md').exists())
            summary = (directory / 'partial.md').read_text()
            self.assertIn('| K3s | ', summary)
            self.assertIn('| unknown |', summary.split('| K3s | ')[1].splitlines()[0])
            self.assertIn('> Newer releases could not be read: ', summary)


class MatchingTests(unittest.TestCase):
    """Which advisory entries count for a pin, from both sources."""

    def pin(self, component, version):
        return upstream_check.Pin(component, version, 'x', 1)

    def findings(self, pin, repository=(), database=()):
        found = {}
        for data in repository:
            upstream_check._merge(found, upstream_check._advisory(data, pin.component.upstream))
        for data in database:
            upstream_check._merge(found, upstream_check._advisory(data))
        return {(f.advisory.ghsa, f.readable) for f in upstream_check.evaluate([pin], found)}

    def test_the_repositorys_range_counts_beside_the_databases_pseudo_versions(self):
        cloudflared = next(c for c in upstream_check.COMPONENTS if c.name == 'cloudflared')
        # As GHSA-7mjv-x3jf-545x is published in both places.
        own = [advisory('GHSA-7mjv', 'high', [('cloudflared', '<=2023.3.0', '2023.3.1')])]
        reviewed = [advisory('GHSA-7mjv', 'high', [('github.com/cloudflare/cloudflared',
                                                     '< 0.0.0-20230313153246-f686da832f85', '')])]
        self.assertEqual(self.findings(self.pin(cloudflared, '2023.2.0'), own, reviewed), {('GHSA-7mjv', True)})
        # The repository's readable answer stands for a release after the fix.
        self.assertEqual(self.findings(self.pin(cloudflared, '2026.12.0'), own, reviewed), set())
        # With only the database's entry, nobody can tell: it is reported.
        self.assertEqual(self.findings(self.pin(cloudflared, '2026.12.0'), database=reviewed), {('GHSA-7mjv', False)})
        # Neither source readable: it is reported.
        self.assertEqual(self.findings(self.pin(cloudflared, '2023.2.0'), [advisory('GHSA-7mjv', 'high', [
            ('cloudflared', 'all releases before the fix', '')])], reviewed), {('GHSA-7mjv', False)})

    def test_the_reviewed_database_decides_when_it_can_be_read(self):
        coredns = upstream_check.BUNDLED['mirrored-coredns-coredns']
        # As GHSA-93mf-426m-g6x9: CoreDNS's own range has lost its upper bound.
        own = [advisory('GHSA-93mf', 'high', [('github.com/coredns/coredns', '>=1.2.0', '1.12.4')])]
        reviewed = [advisory('GHSA-93mf', 'high', [('github.com/coredns/coredns', '>= 1.2.0, < 1.12.4', '1.12.4')])]
        self.assertEqual(self.findings(self.pin(coredns, '1.14.7'), own, reviewed), set())
        self.assertEqual(self.findings(self.pin(coredns, '1.12.3'), own, reviewed), {('GHSA-93mf', True)})
        # Before the database has it, the repository's range decides.
        self.assertEqual(self.findings(self.pin(coredns, '1.14.7'), own), {('GHSA-93mf', True)})
        # And the database's covering range counts when the repository's says otherwise.
        self.assertEqual(self.findings(self.pin(coredns, '1.12.3'), [advisory('GHSA-93mf', 'high', [
            ('github.com/coredns/coredns', '< 1.2.0', '')])], reviewed), {('GHSA-93mf', True)})

    def test_k3ss_own_range_decides_where_the_database_cannot_name_the_revision(self):
        k3s = next(c for c in upstream_check.COMPONENTS if c.name == 'K3s')
        # Go versions have no +k3sN revision, so the database writes a fix in
        # v1.37.3+k3s2 as 1.37.3, as GHSA-m4hf-6vgr-75r2 writes v1.28.1+k3s1 as 1.28.1.
        own = [advisory('GHSA-k3s2', 'high', [('github.com/k3s-io/k3s', '< v1.37.3+k3s2', 'v1.37.3+k3s2')])]
        reviewed = [advisory('GHSA-k3s2', 'high', [('github.com/k3s-io/k3s', '>= 1.36.0, < 1.37.3', '1.37.3')])]
        self.assertEqual(self.findings(self.pin(k3s, 'v1.37.3+k3s1'), own, reviewed), {('GHSA-k3s2', True)})
        self.assertEqual(self.findings(self.pin(k3s, 'v1.37.3+k3s2'), own, reviewed), set())
        # Where no bound is the pinned version, the database still decides.
        self.assertEqual(self.findings(self.pin(k3s, 'v1.35.9+k3s1'), own, reviewed), set())
        # Where K3s has no range on the pin's line, or none it can read, nobody can tell: it is reported.
        for repository in [(), [advisory('GHSA-k3s2', 'high', [('github.com/k3s-io/k3s', 'releases before the fix', '')])],
                           [advisory('GHSA-k3s2', 'high', [('github.com/k3s-io/k3s', '< v1.38.1+k3s1', '')])]]:
            with self.subTest(repository=repository):
                self.assertEqual(self.findings(self.pin(k3s, 'v1.37.3+k3s1'), repository, reviewed),
                                 {('GHSA-k3s2', False)})
        # So is the last vulnerable release without its revision.
        self.assertEqual(self.findings(self.pin(k3s, 'v1.37.3+k3s2'), database=[advisory('GHSA-k3s2', 'high', [
            ('github.com/k3s-io/k3s', '<= 1.37.3', '1.37.4')])]), {('GHSA-k3s2', False)})
        # A lower bound without the revision covers every revision: the database decides.
        introduced = [advisory('GHSA-k3s2', 'high', [('github.com/k3s-io/k3s', '>= 1.37.3, < 1.37.5', '1.37.5')])]
        self.assertEqual(self.findings(self.pin(k3s, 'v1.37.3+k3s1'), database=introduced), {('GHSA-k3s2', True)})
        self.assertEqual(self.findings(self.pin(k3s, 'v1.37.3+k3s1'), [advisory('GHSA-k3s2', 'high', [
            ('github.com/k3s-io/k3s', '< v1.37.2+k3s1', '')])], introduced), {('GHSA-k3s2', True)})
        # Any other range that covers the pin still counts, from either source.
        for repository, database in [
                ([('github.com/k3s-io/k3s', '< v1.37.3+k3s1', ''), ('github.com/k3s-io/k3s', '>= v1.30.0, < v1.38.0', '')],
                 [('github.com/k3s-io/k3s', '< 1.37.3', '')]),
                ([('github.com/k3s-io/k3s', '< v1.37.3+k3s1', '')],
                 [('github.com/k3s-io/k3s', '< 1.37.3', ''), ('github.com/k3s-io/k3s', '>= 1.30.0, < 1.38.0', '')])]:
            with self.subTest(repository=repository, database=database):
                self.assertEqual(self.findings(self.pin(k3s, 'v1.37.3+k3s1'), [advisory('GHSA-k3s2', 'high', repository)],
                                               [advisory('GHSA-k3s2', 'high', database)]), {('GHSA-k3s2', True)})
        # A database bound that names the revision can decide.
        self.assertEqual(self.findings(self.pin(k3s, 'v1.37.3+k3s2'), [advisory('GHSA-k3s2', 'high', [
            ('github.com/k3s-io/k3s', '< v1.37.3+k3s3', '')])], [advisory('GHSA-k3s2', 'high', [
                ('github.com/k3s-io/k3s', '< 1.37.3+k3s2', '')])]), set())

    def test_a_fix_on_another_release_line_does_not_cover_the_pins_line(self):
        k3s = next(c for c in upstream_check.COMPONENTS if c.name == 'K3s')
        # As GHSA-m4hf-6vgr-75r2: K3s gives each line's fix as an upper bound
        # alone, and the database gives the same fixes without the revision.
        own = [advisory('GHSA-m4hf', 'high', [('k3s-io/k3s', f'< v{fix}+k3s1', f'v{fix}+k3s1')
                                              for fix in ('1.24.17', '1.25.13', '1.26.8', '1.27.5', '1.28.1')])]
        reviewed = [advisory('GHSA-m4hf', 'high', [('github.com/k3s-io/k3s', '< 1.24.17', '1.24.17')] + [
            ('github.com/k3s-io/k3s', f'>= {line}.0, < {fix}', fix)
            for line, fix in (('1.25', '1.25.13'), ('1.26', '1.26.8'), ('1.27', '1.27.5'), ('1.28', '1.28.1'))])]
        for repository, database in [(own, reviewed), (own, ())]:
            with self.subTest(database=bool(database)):
                for fix in ('1.24.17', '1.25.13', '1.26.8', '1.27.5', '1.28.1'):
                    self.assertEqual(self.findings(self.pin(k3s, f'v{fix}+k3s1'), repository, database), set())
                self.assertEqual(self.findings(self.pin(k3s, 'v1.27.4+k3s1'), repository, database), {('GHSA-m4hf', True)})
                # A line with no fix of its own, and one older than every fix, are covered.
                self.assertEqual(self.findings(self.pin(k3s, 'v1.23.9+k3s1'), repository, database), {('GHSA-m4hf', True)})
        self.assertEqual(self.findings(self.pin(k3s, 'v1.27.9+k3s1'), [advisory('GHSA-m4hf', 'high', [
            ('k3s-io/k3s', '< v1.26.8+k3s1', ''), ('k3s-io/k3s', '< v1.28.1+k3s1', '')])]), {('GHSA-m4hf', True)})
        # As GHSA-jxr7-mqhw-9p98, with the last vulnerable release of each line.
        last = [advisory('GHSA-jxr7', 'high', [('github.com/k3s-io/k3s', '<=v1.35.2+k3s1', 'v1.35.3+k3s1'),
                                               ('github.com/k3s-io/k3s', '<=v1.34.5+k3s1', 'v1.34.6+k3s1')])]
        self.assertEqual(self.findings(self.pin(k3s, 'v1.34.6+k3s1'), last), set())
        self.assertEqual(self.findings(self.pin(k3s, 'v1.34.5+k3s1'), last), {('GHSA-jxr7', True)})
        # A range with a lower bound says which lines it covers, and one that cannot be read is still reported.
        for range_, expected in [('>= v1.20.0, < v1.30.0', True), ('\u2265 v1.20.0, < v1.30.0', True),
                                 ('releases before the fix', False), ('v1.20.0 through v1.29.9', False),
                                 ('< v1.28.1+k3s1 on every older line', False)]:
            with self.subTest(range_=range_):
                self.assertEqual(self.findings(self.pin(k3s, 'v1.27.5+k3s1'), [advisory('GHSA-m4hf', 'high', [
                    ('k3s-io/k3s', '< v1.27.5+k3s1', ''), ('k3s-io/k3s', range_, '')])]), {('GHSA-m4hf', expected)})
        # The pin's line counts as named only by a range that can be read.
        self.assertEqual(self.findings(self.pin(k3s, 'v1.27.4+k3s1'), [advisory('GHSA-m4hf', 'high', [
            ('k3s-io/k3s', 'v1.27.0 through v1.27.4+k3s1', ''), ('k3s-io/k3s', '< v1.28.1+k3s1', '')])]),
            {('GHSA-m4hf', True)})
        # Only K3s writes its fixes so. Elsewhere, and in the database, an
        # upper bound alone on a later line still covers the pin: 1.11.4 may
        # have been a fix that did not hold.
        coredns = upstream_check.BUNDLED['mirrored-coredns-coredns']
        lines = [('github.com/coredns/coredns', '< 1.11.4', '1.11.4'), ('github.com/coredns/coredns', '< 1.12.4', '1.12.4')]
        self.assertEqual(self.findings(self.pin(coredns, '1.11.5'), database=[advisory('GHSA-line', 'high', lines)]),
                         {('GHSA-line', True)})
        self.assertEqual(self.findings(self.pin(coredns, '1.11.5'), [advisory('GHSA-line', 'high', lines)]),
                         {('GHSA-line', True)})
        self.assertEqual(self.findings(self.pin(k3s, 'v1.27.5+k3s1'), database=[advisory('GHSA-m4hf', 'high', [
            ('github.com/k3s-io/k3s', '< 1.27.5+k3s1', ''), ('github.com/k3s-io/k3s', '< 1.28.1+k3s1', '')])]),
            {('GHSA-m4hf', True)})

    def test_a_repository_names_its_own_package_in_many_ways(self):
        coredns = upstream_check.BUNDLED['mirrored-coredns-coredns']
        pin = self.pin(coredns, '1.14.2')
        for package in ('https://github.com/coredns/coredns', 'github.com/coredns/coredns/', 'coredns/coredns',
                        'github.com/coredns/coredns/plugin/forward', 'CoreDNS', 'docker.io/coredns/coredns',
                        'docker.io/coredns/coredns:1.14.2', 'coredns/coredns@sha256:' + 'a' * 64,
                        'docker.io/coredns/coredns:1.14.2@sha256:' + 'a' * 64, 'ghcr.io/coredns/coredns', ''):
            with self.subTest(package=package):
                self.assertEqual(self.findings(pin, [advisory('GHSA-own', 'high', [(package, '< 1.14.3', '1.14.3')])]),
                                 {('GHSA-own', True)})
        # Another project's module, even with the same name, is not CoreDNS.
        for package in ('Go', 'The Go Programming Language', 'stdlib', 'github.com/miekg/dns', 'github.com/acme/coredns'):
            with self.subTest(package=package):
                self.assertEqual(self.findings(pin, [advisory('GHSA-other', 'high', [(package, '< 1.25.4', '1.25.4')])]),
                                 set())
        # Traefik's image is library/traefik on Docker Hub, however it is written.
        traefik = self.pin(upstream_check.TRAEFIK, 'v3.7.15')
        for package in ('traefik', 'library/traefik', 'docker.io/library/traefik:v3.7.15', 'index.docker.io/library/traefik'):
            with self.subTest(package=package):
                self.assertEqual(self.findings(traefik, [advisory('GHSA-own', 'high', [(package, '< 3.7.16', '3.7.16')])]),
                                 {('GHSA-own', True)})
        # In the database an entry counts only for the module it names.
        self.assertEqual(self.findings(pin, database=[advisory('GHSA-db', 'high', [('coredns', '< 1.14.3', '')])]), set())
        self.assertEqual(self.findings(pin, database=[advisory('GHSA-db', 'high', [
            ('github.com/coredns/coredns/plugin/forward', '< 1.14.3', '')])]), {('GHSA-db', True)})

    def test_the_module_path_of_another_major_counts_only_for_this_majors_range(self):
        pin = self.pin(upstream_check.TRAEFIK, 'v3.7.15')
        for package, range_, expected in [
                ('github.com/traefik/traefik/v3', '< 3.7.16', True),
                ('github.com/traefik/traefik/v3/pkg/middlewares', '< 3.7.16', True),
                # As GHSA-7v4p-328v-8v5g: a v3 range under the path without /v3.
                ('github.com/traefik/traefik', '>= 3.0.0-beta1, < 3.7.16', True),
                # As GHSA-8fcf-v89g-xpg6: that path's own range, which is v1.
                ('github.com/traefik/traefik', '> 0', False),
                ('github.com/traefik/traefik/v2', '>= 2.0.0, < 2.11.30', False),
                ('github.com/traefik/traefik/v2/pkg/server', '< 3.7.16', True),
                ('github.com/traefik/traefik', '\u2265 v3.0.0, \u2264 v3.7.20', True),
                ('github.com/traefik/traefik', '\u2265 v2.0.0, \u2264 v2.11.20', False),
                # Words are not read, but a v3 range is reported to be checked by hand.
                ('github.com/traefik/traefik', 'v3.0.0 through v3.7.20', None),
                # So is a range that names no version it can read.
                ('github.com/traefik/traefik', 'all versions', None),
                ('github.com/traefik/traefik', 'v3.x', None)]:
            with self.subTest(package=package, range=range_):
                self.assertEqual(self.findings(pin, database=[advisory('GHSA-t', 'high', [(package, range_, '')])]),
                                 {True: {('GHSA-t', True)}, None: {('GHSA-t', False)}, False: set()}[expected])

    def test_an_advisory_checked_by_hand_can_be_ignored(self):
        fake = FakeUpstream()
        reason = 'checked by hand: the vulnerable middleware is not configured'
        ignored = {('GHSA-aaaa-traefik', 'Traefik', '3.7.15'): reason, ('GHSA-ffff-coredns', 'CoreDNS', '1.14.7'): 'not used'}
        with unittest.mock.patch.dict(upstream_check.IGNORED, ignored):
            result = check(fake)
            with tempfile.TemporaryDirectory() as directory, contextlib.redirect_stderr(io.StringIO()), tool(fake):
                status = upstream_check.main(['--summary', str(Path(directory) / 'summary.md')])
        self.assertEqual(status, 0)
        self.assertEqual({(f.advisory.ghsa, f.ignored) for f in result.findings},
                         {('GHSA-aaaa-traefik', reason), ('GHSA-ffff-coredns', 'not used')})
        report = upstream_check.markdown(result)
        self.assertIn(reason, report.split('checked by hand and ignored')[1])
        self.assertNotIn('Advisories that cover a pinned version', report)
        self.assertEqual(upstream_check.sarif(result)['runs'][0]['results'], [])
        # A pin that moves is checked again.
        moved = {(ghsa, name, '3.7.14'): why for (ghsa, name, _), why in ignored.items()}
        with unittest.mock.patch.dict(upstream_check.IGNORED, moved, clear=True):
            self.assertIn(('GHSA-aaaa-traefik', ''), {(f.advisory.ghsa, f.ignored) for f in check(FakeUpstream()).findings})


class Response:
    """What urlopen returns, or a body whose read fails partway."""

    def __init__(self, body=b'', headers=None, error=None):
        self.body, self.headers, self.error = body, headers or {}, error

    def __enter__(self):
        return self

    def __exit__(self, *exception):
        return False

    def read(self):
        if self.error:
            raise self.error
        return self.body


class UpstreamTests(unittest.TestCase):
    """The real Upstream, with urlopen answering."""

    def answer(self, responses):
        requests = []

        def urlopen(request, timeout):
            requests.append(request)
            response = responses[urlsplit(request.full_url).path]
            if isinstance(response, Exception):
                raise response
            return response
        return unittest.mock.patch.object(upstream_check, 'urlopen', urlopen), requests

    def test_whatever_stops_a_response_is_a_check_error(self):
        url = '/repos/cloudflare/cloudflared/releases'
        for label, response, message in [
                ('a body cut short', Response(error=http.client.IncompleteRead(b'[{"tag', 90)), 'IncompleteRead'),
                ('a dropped connection', http.client.RemoteDisconnected('Remote end closed connection without response'),
                 'Remote end closed connection'),
                ('a reset', Response(error=ConnectionResetError(104, 'Connection reset by peer')), 'Connection reset'),
                ('not JSON', Response(b'<html>'), 'not JSON')]:
            patch, _ = self.answer({url: response})
            with self.subTest(label), patch, self.assertRaisesRegex(CheckError, re.escape(upstream_check.API + url) + ': .*' + message):
                upstream_check.Upstream().json(url)

    def test_releases_cut_short_leave_the_advisories(self):
        class Interrupted(FakeUpstream):
            def json(self, url, pages=upstream_check.MAX_PAGES):
                if urlsplit(url).path.endswith('/releases'):
                    # The real reader, which tool() replaces with this fake.
                    return REAL_UPSTREAM().json(url, pages)
                return super().json(url, pages)
        patch, _ = self.answer({'/repos/fluxcd/flux2/releases': Response(error=http.client.IncompleteRead(b'[', 9))})
        with tempfile.TemporaryDirectory() as directory, patch, tool(Interrupted()), \
                contextlib.redirect_stderr(io.StringIO()):
            sarif = Path(directory) / 'out.sarif'
            self.assertEqual(upstream_check.main(['--summary', str(Path(directory) / 'summary.md'), '--sarif', str(sarif)]), 2)
            self.assertIn('GHSA-aaaa-traefik/traefik', {result['ruleId'] for result in
                                                         json.loads(sarif.read_text())['runs'][0]['results']})

    def test_an_images_digests_on_docker_hub(self):
        index = json.dumps({'mediaType': 'application/vnd.oci.image.index.v1+json', 'manifests': [
            {'digest': 'sha256:' + 'a' * 64, 'platform': {'os': 'linux', 'architecture': 'amd64'}},
            {'digest': 'sha256:' + 'e' * 64, 'platform': {'os': 'unknown', 'architecture': 'unknown'}}]}).encode()
        token = Response(json.dumps({'token': 'anonymous'}).encode())
        patch, requests = self.answer({'/token': token, '/v2/rancher/k3s-upgrade/manifests/v1.37.2-k3s1': Response(index)})
        with patch:
            found = upstream_check.Upstream('github-token').digests('rancher/k3s-upgrade', 'v1.37.2-k3s1')
        # The index's own digest is its hash; an attestation is no image to run.
        self.assertEqual(found, {'sha256:' + hashlib.sha256(index).hexdigest(), 'sha256:' + 'a' * 64})
        self.assertEqual(parse_qs(urlsplit(requests[0].full_url).query)['scope'], ['repository:rancher/k3s-upgrade:pull'])
        self.assertEqual(requests[1].get_header('Authorization'), 'Bearer anonymous')
        self.assertIn('application/vnd.oci.image.index.v1+json', requests[1].get_header('Accept'))
        for label, responses, message in [
                ('no token', {'/token': Response(b'{}')}, 'no token to read rancher/k3s-upgrade'),
                ('not a manifest', {'/token': token, '/v2/rancher/k3s-upgrade/manifests/v1.37.2-k3s1': Response(b'[]')},
                 'not an image manifest'),
                ('a tag Docker Hub does not have', {'/token': token, '/v2/rancher/k3s-upgrade/manifests/v1.37.2-k3s1':
                                                    upstream_check.HTTPError('https://x', 404, 'Not Found', {}, None)},
                 'HTTP 404 Not Found')]:
            patch, _ = self.answer(responses)
            with self.subTest(label), patch, self.assertRaisesRegex(CheckError, message):
                upstream_check.Upstream().digests('rancher/k3s-upgrade', 'v1.37.2-k3s1')

    def test_an_images_digests_in_another_registry(self):
        index = json.dumps({'mediaType': 'application/vnd.oci.image.index.v1+json', 'manifests': [
            {'digest': 'sha256:' + 'a' * 64, 'platform': {'os': 'linux', 'architecture': 'amd64'}}]}).encode()
        token = Response(json.dumps({'token': 'anonymous'}).encode())
        patch, requests = self.answer({'/token': token, '/v2/nvidia/k8s-device-plugin/manifests/v0.20.2': Response(index)})
        with patch:
            found = upstream_check.Upstream().digests('nvcr.io/nvidia/k8s-device-plugin', 'v0.20.2')
        self.assertEqual(found, {'sha256:' + hashlib.sha256(index).hexdigest(), 'sha256:' + 'a' * 64})
        self.assertEqual(urlsplit(requests[0].full_url)[:3], ('https', 'nvcr.io', '/token'))
        self.assertEqual(parse_qs(urlsplit(requests[0].full_url).query),
                         {'service': ['registry'], 'scope': ['repository:nvidia/k8s-device-plugin:pull']})
        self.assertEqual(requests[1].full_url, 'https://nvcr.io/v2/nvidia/k8s-device-plugin/manifests/v0.20.2')
        self.assertEqual(requests[1].get_header('Authorization'), 'Bearer anonymous')
        # A registry without a known API stops the check instead of asking Docker Hub.
        for image in ('ghcr.io/livepeer/node', 'localhost:5000/node', 'localhost/node'):
            patch, requests = self.answer({})
            with self.subTest(image), patch, self.assertRaisesRegex(CheckError, 'no registry API is known for'):
                upstream_check.Upstream().digests(image, 'v1')
            self.assertEqual(requests, [])


class PaginationTests(unittest.TestCase):
    def test_next_link(self):
        header = ('<https://api.github.com/advisories?after=Y3Vy%3D%3D&per_page=100>; rel="next", '
                  '<https://api.github.com/advisories?per_page=100>; rel="first"')
        self.assertEqual(upstream_check._next_link(header), 'https://api.github.com/advisories?after=Y3Vy%3D%3D&per_page=100')
        self.assertIsNone(upstream_check._next_link('<https://api.github.com/x?page=1>; rel="prev"'))
        self.assertIsNone(upstream_check._next_link(None))


if __name__ == '__main__':
    unittest.main()
