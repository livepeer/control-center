"""Tests for tools/upstream-check.py with canned upstream responses; no network."""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import shutil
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
            # The reviewed entry replaces the repository's, as the database does.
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
            return ('docker.io/rancher/klipper-helm:v0.13.3-build20261021\n'
                    'docker.io/rancher/mirrored-coredns-coredns:1.14.7\n'
                    'docker.io/rancher/mirrored-library-traefik:3.7.15\n'
                    'docker.io/rancher/mirrored-pause:3.10.2\n')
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
                ('v1.37.2+k3s1', '>= v1.2 or so', None),
                ('v1.37.2+k3s1', '', None)]:
            with self.subTest(version=version, range=range_):
                self.assertIs(upstream_check.in_range(parse_version(version), range_), expected)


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
        self.assertEqual(finding.ranges, [('github.com/traefik/traefik/v3', '>= v3.7.0, <= v3.7.20', 'v3.7.21')])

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


class PaginationTests(unittest.TestCase):
    def test_next_link(self):
        header = ('<https://api.github.com/advisories?after=Y3Vy%3D%3D&per_page=100>; rel="next", '
                  '<https://api.github.com/advisories?per_page=100>; rel="first"')
        self.assertEqual(upstream_check._next_link(header), 'https://api.github.com/advisories?after=Y3Vy%3D%3D&per_page=100')
        self.assertIsNone(upstream_check._next_link('<https://api.github.com/x?page=1>; rel="prev"'))
        self.assertIsNone(upstream_check._next_link(None))


if __name__ == '__main__':
    unittest.main()
