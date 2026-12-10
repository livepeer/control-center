"""Tests for tools/upstream-check.py with canned upstream responses; no network."""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest
import unittest.mock
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('upstream_check', ROOT / 'tools/upstream-check.py')
upstream_check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(upstream_check)
CheckError, parse_version = upstream_check.CheckError, upstream_check.parse_version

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


def pinned_tree(directory):
    """Copy the files that hold pins, so a test can change them."""
    for location in {location.path for component in upstream_check.COMPONENTS for location in component.locations}:
        target = directory / location
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / location, target)
    return directory


def advisory(ghsa, severity, ranges, url='', score=None):
    return {'ghsa_id': ghsa, 'severity': severity, 'summary': ghsa + ' summary', 'html_url': url or 'https://x/' + ghsa,
            'withdrawn_at': None, 'cvss_severities': {'cvss_v3': {'score': score or 0.0}, 'cvss_v4': {'score': 0.0}},
            'vulnerabilities': [{'package': {'ecosystem': 'go', 'name': name}, 'vulnerable_version_range': range_,
                                 'patched_versions': patched} for name, range_, patched in ranges]}


def release(tag, published='2026-12-01', prerelease=False, draft=False):
    return {'tag_name': tag, 'published_at': published + 'T00:00:00Z', 'prerelease': prerelease, 'draft': draft}


class FakeUpstream:
    """Answers the requests that upstream_check.check makes, from the pins in root."""

    def __init__(self, root=ROOT):
        pins = {pin.component.name: pin.version for pin in upstream_check.read_pins(root)}
        self.k3s, self.flux = pins['K3s'], pins['Flux']
        self.requests = []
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
        self.releases = {
            'fluxcd/flux2': [release('v2.11.0-rc.1', prerelease=True), release('v2.11.0', '2026-12-05'),
                             release('v2.10.9', '2026-12-04', draft=True), release('v2.10.1', '2026-11-20'), release(self.flux)],
            'google/gvisor': [release('release-20991231.0', '2099-12-31')],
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
                    if any(v['package']['name'] in affects for v in entry['vulnerabilities'])]
        if parts.path.endswith('/releases'):
            return self.releases[parts.path.split('/', 2)[2].rsplit('/', 1)[0]]
        raise AssertionError('unexpected request ' + url)

    def file(self, repository, ref, path):
        if (repository, ref, path) == ('k3s-io/k3s', self.k3s, upstream_check.K3S_IMAGES):
            return self.image_list
        if repository == 'fluxcd/flux2' and ref == self.flux and path.startswith('manifests/bases/'):
            name = path.split('/')[2]
            return (f'resources:\n- https://github.com/fluxcd/{name}/releases/download/v1.10.1/{name}.crds.yaml\n'
                    f'- https://github.com/fluxcd/{name}/releases/download/v1.10.1/{name}.deployment.yaml\n')
        raise AssertionError(f'unexpected file {repository}@{ref}:{path}')


class PinTests(unittest.TestCase):
    def test_every_pin_is_read_from_the_tree(self):
        pins = upstream_check.read_pins()
        self.assertTrue({'K3s', 'Flux', 'gVisor', 'cloudflared', 'System Upgrade Controller'}
                        <= {pin.component.name for pin in pins})
        for pin in pins:
            with self.subTest(pin=pin.label, path=pin.path):
                self.assertIsNotNone(parse_version(pin.version))
                self.assertIn(pin.version, (ROOT / pin.path).read_text().splitlines()[pin.line - 1])
        self.assertEqual(upstream_check.flux_controllers(), ['source-controller', 'kustomize-controller'])

    def test_a_moved_or_repeated_pin_stops_the_check(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pinned_tree(Path(directory))
            bootstrap = root / upstream_check.BOOTSTRAP
            text = bootstrap.read_text()
            bootstrap.write_text(text.replace("K3S_VERSION='", "K3S_RELEASE='"))
            with self.assertRaisesRegex(CheckError, 'expected one K3s version, found none'):
                upstream_check.read_pins(root)
            bootstrap.write_text(text + "\nGVISOR_VERSION='release-20200101.0'\n")
            with self.assertRaisesRegex(CheckError, 'expected one gVisor version'):
                upstream_check.read_pins(root)

    def test_an_explicit_traefik_image_replaces_the_bundled_one(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pinned_tree(Path(directory))
            (root / 'runtime/config/traefik.yaml').write_text(TRAEFIK_PIN)
            fake = FakeUpstream(root)
            result = upstream_check.check(fake, root)
        traefik = [pin for pin in result.pins if pin.component.name == 'Traefik']
        self.assertEqual([(pin.version, pin.path, pin.line, pin.via) for pin in traefik],
                         [('v3.7.21', 'runtime/config/traefik.yaml', 8, '')])
        # 3.7.21 is outside every Traefik range above.
        self.assertFalse([f for f in result.findings if f.pin.component.name == 'Traefik'])


    def test_the_traefik_pin_is_read_as_helm_reads_it(self):
        values = TRAEFIK_PIN.split('    image:\n')[1].split('    service:\n')[0]
        image = '    image:\n' + values
        unpinned = TRAEFIK_PIN.replace(image, '')
        read = {
            'a registry line between': TRAEFIK_PIN.replace('      tag:', '      registry: docker.io\n      tag:'),
            'the tag first': TRAEFIK_PIN.replace(values, '      tag: "v3.7.21"\n      repository: docker.io/library/traefik\n'),
            'flow style': TRAEFIK_PIN.replace(image, '    image: {repository: library/traefik, tag: v3.7.21}\n'),
            'Rancher\'s mirror': TRAEFIK_PIN.replace('library/traefik', 'rancher/mirrored-library-traefik'),
            'a tag only': TRAEFIK_PIN.replace('      repository: library/traefik\n', ''),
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
            'invalid YAML': (TRAEFIK_PIN.replace('      tag:', '      tag\t:'), 'is not valid YAML'),
            'no HelmChartConfig': (TRAEFIK_PIN.replace('kind: HelmChartConfig', 'kind: ConfigMap'), 'found none'),
            'two HelmChartConfigs': (TRAEFIK_PIN + '---\n' + TRAEFIK_PIN, 'found {"name": "traefik"'),
            # A HelmChartConfig applies only to the chart of the same name and namespace.
            'another namespace': (TRAEFIK_PIN.replace('namespace: kube-system', 'namespace: default'),
                                  'found {"name": "traefik", "namespace": "default"}'),
            'no namespace': (TRAEFIK_PIN.replace(', namespace: kube-system', ''), 'found {"name": "traefik"}'),
            'another chart': (TRAEFIK_PIN.replace('{name: traefik,', '{name: traefik-crd,'), 'found {"name": "traefik-crd"'),
            'values from a secret': (TRAEFIK_PIN.replace('spec:\n', 'spec:\n  valuesSecrets: [{name: traefik-values}]\n', 1),
                                     'spec has fields this check does not read: valuesSecrets'),
            'values that are not a string': (TRAEFIK_PIN.replace('valuesContent: |-', 'valuesContent:'),
                                             'valuesContent must be a string'),
        }
        not_pinned = {
            'no image values': unpinned,
            'a commented-out line': unpinned + '    # image: {repository: library/traefik, tag: v3.7.21}\n',
            'a trailing comment': unpinned + '    extra: {} # was {tag: v3.7.21}\n',
            'commented-out block lines': unpinned + '    #image:\n    #  tag: v3.7.21\n',
            # Helm reads these as keys of their own, not as the image's.
            'a dotted key': unpinned + '    image.tag: v3.7.21\n',
            'a tag outside image': unpinned + '    tag: v3.7.21\n',
        }
        with tempfile.TemporaryDirectory() as directory:
            root = pinned_tree(Path(directory))
            path = root / 'runtime/config/traefik.yaml'

            def traefik(text):
                path.write_text(text)
                return [(pin.version, pin.line) for pin in upstream_check.read_pins(root) if pin.component.name == 'Traefik']
            for label, text in read.items():
                with self.subTest(label):
                    self.assertEqual([version for version, _ in traefik(text)], ['v3.7.21'])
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
                     'traefik@sha256:')]:
                with self.subTest(name):
                    other = root / name
                    other.parent.mkdir(parents=True, exist_ok=True)
                    other.write_text(text)
                    with self.assertRaisesRegex(CheckError, re.escape(f'{name} has {found}')):
                        upstream_check.read_pins(root)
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
            # Words such as Traefik's CRD group are not an image.
            other = root / 'api/internal/controlplane/machineconfig/ingress.go'
            other.write_text('apiVersion: traefik.io/v1alpha1\nkind: IngressRoute\n')
            self.assertEqual(len(traefik(TRAEFIK_PIN)), 1)
            other.unlink()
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
        k3s = next(pin for pin in upstream_check.read_pins(ROOT) if pin.component.name == 'K3s')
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

    def test_flux_installs_its_components_and_any_extra(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pinned_tree(Path(directory))
            path = root / upstream_check.BOOTSTRAP
            original = path.read_text()
            line = next(line for line in original.splitlines() if '--components ' in line)
            for flags, expected in [
                    ('--components source-controller,kustomize-controller', ['source-controller', 'kustomize-controller']),
                    ('--components=source-controller', ['source-controller']),
                    ('--components source-controller --components-extra image-reflector-controller,image-automation-controller',
                     ['source-controller', 'image-reflector-controller', 'image-automation-controller']),
                    ('--components-extra=image-reflector-controller --components=source-controller',
                     ['source-controller', 'image-reflector-controller'])]:
                with self.subTest(flags):
                    path.write_text(original.replace(line, '    ' + flags + ' --export > flux.yaml'))
                    self.assertEqual(upstream_check.flux_controllers(root), expected)
            for flags in ['--components-extra image-reflector-controller', '--components a --components b']:
                with self.subTest(flags), self.assertRaisesRegex(CheckError, 'expected one flux install --components list'):
                    path.write_text(original.replace(line, '    ' + flags + ' --export > flux.yaml'))
                    upstream_check.flux_controllers(root)

    def test_every_release_page_is_read(self):
        fake, read = FakeUpstream(), []
        original = fake.json

        def json(url, pages=upstream_check.MAX_PAGES):
            if urlsplit(url).path.endswith('/releases'):
                read.append(pages)
            return original(url, pages)
        fake.json = json
        upstream_check.check(fake)
        self.assertTrue(read)
        self.assertEqual(set(read), {upstream_check.MAX_PAGES})

    def test_every_flux_controller_must_be_read(self):
        flux = next(pin for pin in upstream_check.read_pins(ROOT) if pin.component.name == 'Flux')

        class Manifests(FakeUpstream):
            def __init__(self, tags):
                super().__init__()
                self.tags = tags

            def file(self, repository, ref, path):
                name = path.split('/')[2]
                return ''.join(f'- https://github.com/fluxcd/{name}/releases/download/{tag}/{name}.crds.yaml\n'
                               for tag in self.tags)
        self.assertEqual([pin.label for pin in upstream_check.controller_pins(Manifests(['v1.10.1', 'v1.10.1']), flux,
                                                                              ['source-controller'])],
                         ['source-controller v1.10.1'])
        for tags, found in [(['vnext'], 'vnext'), (['v1.10.1', 'v1.10.2'], 'v1.10.1, v1.10.2'), ([], 'none')]:
            with self.subTest(tags=tags), self.assertRaisesRegex(CheckError, 'one source-controller release with a '
                                                                              'version, found ' + found):
                upstream_check.controller_pins(Manifests(tags), flux, ['source-controller'])


class CheckTests(unittest.TestCase):
    def setUp(self):
        self.fake = FakeUpstream()
        self.result = upstream_check.check(self.fake)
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
        found = {(f.pin.label, f.advisory.ghsa, f.readable) for f in upstream_check.check(self.fake).findings}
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
                 'cloudflare/cloudflared lists no release with a version')]:
            with self.subTest(label):
                result = upstream_check.check(fake)
                self.assertIn(message, result.updates_error)
                # The advisories still stand.
                self.assertEqual({f.advisory.ghsa for f in result.findings if f.readable}, {'GHSA-aaaa-traefik'})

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
                         [('GHSA-aaaa-traefik', 'error'), ('GHSA-ffff-coredns', 'warning')])
        traefik = next(r for r in results if r['ruleId'] == 'GHSA-aaaa-traefik')
        location = traefik['locations'][0]['physicalLocation']
        self.assertEqual((location['artifactLocation']['uri'], location['region']['startLine']),
                         (self.k3s.path, self.k3s.line))
        rules = {rule['id']: rule for rule in document['runs'][0]['tool']['driver']['rules']}
        self.assertEqual(rules['GHSA-aaaa-traefik']['properties']['security-severity'], '8.7')
        self.assertEqual(rules['GHSA-ffff-coredns']['properties']['security-severity'], '2.0')

    def test_updates(self):
        found = {(u.component.name, u.version, u.review) for u in self.result.updates}
        k3s_patch = self.k3s.version.replace('+k3s1', '+k3s2')
        self.assertEqual(found, {('K3s', k3s_patch, False), ('K3s', 'v99.1.0+k3s1', True),
                                 ('Flux', 'v2.10.1', False), ('Flux', 'v2.11.0', True),
                                 ('gVisor', 'release-20991231.0', False)})
        text = upstream_check.updates_markdown(self.result)
        self.assertIn(f'| K3s | `{self.k3s.version}` | `{k3s_patch}` | - | patch | `runtime/bootstrap-livepeer.sh`, '
                      '`runtime/tests/test_bootstrap.py` |', text)
        self.assertIn('| gVisor | ', text)
        self.assertIn('| release |', text.split('| gVisor |')[1].splitlines()[0])
        self.assertEqual(upstream_check.updates_markdown(upstream_check.Result([])), '')

    def test_exit_status_and_outputs(self):
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            stderr = io.StringIO()
            with unittest.mock.patch.object(upstream_check, 'Upstream', return_value=self.fake), \
                    unittest.mock.patch.object(upstream_check, 'default_token', return_value=None), \
                    contextlib.redirect_stderr(stderr):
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
            with unittest.mock.patch.object(upstream_check, 'Upstream', return_value=Failing()), \
                    unittest.mock.patch.object(upstream_check, 'default_token', return_value=None), \
                    contextlib.redirect_stderr(stderr):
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
            with unittest.mock.patch.object(upstream_check, 'Upstream', return_value=NoReleases()), \
                    unittest.mock.patch.object(upstream_check, 'default_token', return_value=None), \
                    contextlib.redirect_stderr(stderr):
                status = upstream_check.main(['--summary', str(directory / 'partial.md'),
                                              '--sarif', str(directory / 'partial.sarif'),
                                              '--updates', str(directory / 'partial-updates.md')])
            self.assertEqual(status, 2)
            self.assertIn('Traefik 3.7.15: covered by GHSA-aaaa-traefik', stderr.getvalue())
            self.assertIn('newer releases could not be read: ' + upstream_check.K3S_CHANNELS, stderr.getvalue())
            self.assertIn('GHSA-aaaa-traefik', {result['ruleId'] for result in json.loads(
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

    def test_a_repository_names_its_own_package_in_many_ways(self):
        coredns = upstream_check.BUNDLED['mirrored-coredns-coredns']
        pin = self.pin(coredns, '1.14.2')
        for package in ('https://github.com/coredns/coredns', 'github.com/coredns/coredns/', 'coredns/coredns',
                        'github.com/coredns/coredns/plugin/forward', 'CoreDNS', 'docker.io/coredns/coredns',
                        'docker.io/coredns/coredns:1.14.2', 'coredns/coredns@sha256:' + 'a' * 64,
                        'docker.io/coredns/coredns:1.14.2@sha256:' + 'a' * 64, ''):
            with self.subTest(package=package):
                self.assertEqual(self.findings(pin, [advisory('GHSA-own', 'high', [(package, '< 1.14.3', '1.14.3')])]),
                                 {('GHSA-own', True)})
        for package in ('Go', 'The Go Programming Language', 'stdlib', 'github.com/miekg/dns'):
            with self.subTest(package=package):
                self.assertEqual(self.findings(pin, [advisory('GHSA-other', 'high', [(package, '< 1.25.4', '1.25.4')])]),
                                 set())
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
            result = upstream_check.check(fake)
            with tempfile.TemporaryDirectory() as directory, contextlib.redirect_stderr(io.StringIO()), \
                    unittest.mock.patch.object(upstream_check, 'Upstream', return_value=fake), \
                    unittest.mock.patch.object(upstream_check, 'default_token', return_value=None):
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
            self.assertIn(('GHSA-aaaa-traefik', ''), {(f.advisory.ghsa, f.ignored) for f in upstream_check.check(FakeUpstream()).findings})


class PaginationTests(unittest.TestCase):
    def test_next_link(self):
        header = ('<https://api.github.com/advisories?after=Y3Vy%3D%3D&per_page=100>; rel="next", '
                  '<https://api.github.com/advisories?per_page=100>; rel="first"')
        self.assertEqual(upstream_check._next_link(header), 'https://api.github.com/advisories?after=Y3Vy%3D%3D&per_page=100')
        self.assertIsNone(upstream_check._next_link('<https://api.github.com/x?page=1>; rel="prev"'))
        self.assertIsNone(upstream_check._next_link(None))


if __name__ == '__main__':
    unittest.main()
