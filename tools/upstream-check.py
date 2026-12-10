#!/usr/bin/env python3
"""Check the third-party components that Control Center pins outside Dependabot.

Dependabot updates Go modules, npm packages, GitHub Actions and Dockerfile base
images. It does not see the K3s, Flux and gVisor releases that
runtime/bootstrap-livepeer.sh installs on machines, the cloudflared release the
tunnels run, the System Upgrade Controller image in the machine bundle, or the
components that K3s bundles, such as Traefik. This tool reads those pins from
the working tree and asks upstream two questions:

- Does a published security advisory cover a pinned version? It reads each
  upstream repository's own advisories, which can appear there days before
  GitHub's advisory database or the Go vulnerability database lists them, or
  never reach either. It also reads GitHub's reviewed advisories for each
  component's Go module.
- Is there a newer release, and does it stay on the pinned minor line (a patch)
  or need a compatibility review?

The Markdown report goes to stdout, or is appended to --summary. --sarif writes
one code scanning result per advisory that covers a pin, at the pin's line.
--updates writes the available updates as Markdown, an empty file when there
are none.

Exit status: 0 when no advisory covers a pin, 1 when one does or an advisory's
version range cannot be read, 2 when the check could not finish. Set
GITHUB_TOKEN or GH_TOKEN for GitHub's authenticated rate limit; the token needs
no scopes.
"""
import argparse
from dataclasses import dataclass, field
from functools import cmp_to_key
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode
from urllib.request import Request, urlopen


ROOT = Path(__file__).resolve().parents[1]
API = 'https://api.github.com'
K3S_CHANNELS = 'https://update.k3s.io/v1-release/channels'
BOOTSTRAP = 'runtime/bootstrap-livepeer.sh'
SUC = 'api/internal/controlplane/machineconfig/templates/system/upgrade-controller/suc.yaml'
MAX_PAGES = 20


class CheckError(Exception):
    pass


@dataclass(frozen=True)
class Location:
    path: str
    # Matched against the whole file in multiline mode; group 1 is the version.
    pattern: str
    # A missing optional pin means the component is not pinned there (Traefik
    # comes with K3s unless runtime/config/traefik.yaml names an image).
    optional: bool = False


@dataclass(frozen=True)
class Component:
    name: str
    upstream: str
    # Package names that advisories use for this component.
    modules: tuple = ()
    locations: tuple = ()
    # Other files that an update of this pin also changes.
    together: tuple = ()
    # Date-based releases have no minor line to stay on.
    calendar: bool = False
    note: str = ''
    # The Go module path carries the major version from v2 on, so
    # github.com/traefik/traefik alone is Traefik v1.
    major_suffix: bool = False


TRAEFIK = Component(
    'Traefik', 'traefik/traefik', ('github.com/traefik/traefik',),
    (Location('runtime/config/traefik.yaml',
              r'^\s+repository: (?:docker\.io/)?(?:library/)?traefik\n\s+tag: (v?\d[^\s@]*)', optional=True),),
    together=('.github/workflows/ci.yml', 'api/internal/controlplane/machineconfig/ingress_test.go'),
    major_suffix=True)

COMPONENTS = (
    Component('K3s', 'k3s-io/k3s', ('github.com/k3s-io/k3s', 'k3s-io/k3s'),
              (Location(BOOTSTRAP, r"^K3S_VERSION='([^']+)'$"),),
              together=('runtime/tests/test_bootstrap.py',)),
    Component('Flux', 'fluxcd/flux2', ('github.com/fluxcd/flux2', 'github.com/fluxcd/flux2/v2'),
              (Location(BOOTSTRAP, r"^FLUX_VERSION='([^']+)'$"),)),
    Component('gVisor', 'google/gvisor', ('gvisor.dev/gvisor',),
              (Location(BOOTSTRAP, r"^GVISOR_VERSION='([^']+)'$"),), calendar=True,
              note='gVisor publishes no security advisories; only its release notes show security fixes.'),
    Component('cloudflared', 'cloudflare/cloudflared', ('github.com/cloudflare/cloudflared',),
              (Location('runtime/services/Dockerfile.tunnel',
                        r'/cloudflare/cloudflared/releases/download/([^/\s]+)/cloudflared-linux-amd64'),
               Location('deploy/compose.yaml', r'^\s+image: cloudflare/cloudflared:([^\s@]+)')),
              together=('.github/workflows/ci.yml', 'api/internal/controlplane/tunnel/ingress_cli_test.go'),
              calendar=True),
    Component('System Upgrade Controller', 'rancher/system-upgrade-controller',
              ('github.com/rancher/system-upgrade-controller',),
              (Location(SUC, r'^\s+image: rancher/system-upgrade-controller:([^\s@]+)'),),
              together=('api/internal/controlplane/machineconfig/bundle_test.go',)),
    TRAEFIK,
)

# Images in K3s's airgap image list that run on machines (servicelb is
# disabled in runtime/config/k3s.yaml), by image name.
BUNDLED = {
    'mirrored-library-traefik': Component(TRAEFIK.name, TRAEFIK.upstream, TRAEFIK.modules,
                                          together=TRAEFIK.together, major_suffix=True),
    'mirrored-coredns-coredns': Component('CoreDNS', 'coredns/coredns', ('github.com/coredns/coredns',)),
    'local-path-provisioner': Component('local-path-provisioner', 'rancher/local-path-provisioner',
                                        ('github.com/rancher/local-path-provisioner',)),
    'mirrored-metrics-server': Component('metrics-server', 'kubernetes-sigs/metrics-server',
                                         ('sigs.k8s.io/metrics-server',)),
}
K3S_IMAGES = 'scripts/airgap/image-list.txt'
BUNDLED_IMAGE = re.compile(r'^docker\.io/rancher/([a-z0-9.-]+):(\S+)$', re.M)
FLUX_COMPONENTS = re.compile(r'--components ([a-z,-]+)')


# Versions -------------------------------------------------------------------

VERSION = re.compile(r'(?:release-|v)?(\d+(?:\.\d+)*)(?:-([0-9A-Za-z.-]+))?(?:\+([0-9A-Za-z.-]+))?')


@dataclass(frozen=True)
class Version:
    numbers: tuple
    pre: tuple = ()
    # The N of a K3s "+k3sN" suffix; other build metadata does not order.
    k3s: int | None = None


def parse_version(text):
    match = VERSION.fullmatch(text.strip())
    if not match:
        return None
    k3s = re.fullmatch(r'k3s(\d*)', match[3] or '')
    return Version(tuple(int(number) for number in match[1].split('.')),
                   tuple(match[2].split('.')) if match[2] else (),
                   int(k3s[1] or 0) if k3s else None)


def _compare_pre(left, right):
    for a, b in zip(left, right):
        if a == b:
            continue
        if a.isdigit() and b.isdigit():
            return -1 if int(a) < int(b) else 1
        if a.isdigit() != b.isdigit():
            return -1 if a.isdigit() else 1
        return -1 if a < b else 1
    return (len(left) > len(right)) - (len(left) < len(right))


def compare(left, right):
    """Order two versions like SemVer, plus K3s's +k3sN revision."""
    width = max(len(left.numbers), len(right.numbers))
    a = left.numbers + (0,) * (width - len(left.numbers))
    b = right.numbers + (0,) * (width - len(right.numbers))
    if a != b:
        return -1 if a < b else 1
    if left.pre != right.pre:
        if not left.pre or not right.pre:
            return 1 if not left.pre else -1
        return _compare_pre(left.pre, right.pre)
    if left.k3s is not None and right.k3s is not None and left.k3s != right.k3s:
        return -1 if left.k3s < right.k3s else 1
    return 0


CONSTRAINT = re.compile(r'(>=|<=|>|<|=)\s*([^\s,]+)')
BARE_VERSION = re.compile(r'(?<![\w.+-])v?\d[^\s,]*')
HOLDS = {'>=': lambda c: c >= 0, '<=': lambda c: c <= 0, '>': lambda c: c > 0,
         '<': lambda c: c < 0, '=': lambda c: c == 0}


def in_range(version, text):
    """Whether an advisory's vulnerable range covers version; None if unreadable.

    Ranges are constraints that all hold, separated by commas or spaces, such as
    ">= v3.7.0, <= v3.7.20" or "< v0.35.0 >= v0.1.0".
    """
    constraints = [(operator, parse_version(bound)) for operator, bound in CONSTRAINT.findall(text)]
    leftover = CONSTRAINT.sub(' ', text).replace(',', ' ').strip()
    if constraints and not leftover and all(bound for _, bound in constraints):
        return all(HOLDS[operator](compare(version, bound)) for operator, bound in constraints)
    # Some old advisories list several upper bounds without operators. Without a
    # lower bound, a version newer than every one they name is not covered.
    named = [parse_version(token) for token in BARE_VERSION.findall(text)]
    if '>' not in text and named and all(bound and compare(version, bound) > 0 for bound in named):
        return False
    return None


# Upstream -------------------------------------------------------------------

def default_token():
    token = os.environ.get('GITHUB_TOKEN') or os.environ.get('GH_TOKEN')
    if token:
        return token
    try:
        result = subprocess.run(['gh', 'auth', 'token'], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return None
    return result.stdout.strip() if result.returncode == 0 else None


def _next_link(header):
    for part in (header or '').split(','):
        match = re.fullmatch(r'\s*<([^>]+)>;\s*rel="next"\s*', part)
        if match:
            return match[1]
    return None


class Upstream:
    """Reads GitHub's REST API and K3s's release channels."""

    def __init__(self, token=None):
        self.token = token

    def _open(self, url, accept):
        headers = {'Accept': accept, 'User-Agent': 'controlcenter-upstream-check'}
        if url.startswith(API):
            headers['X-GitHub-Api-Version'] = '2022-11-28'
            if self.token:
                headers['Authorization'] = 'Bearer ' + self.token
        try:
            return urlopen(Request(url, headers=headers), timeout=30)
        except HTTPError as error:
            raise CheckError(f'{url}: HTTP {error.code} {error.reason}') from error
        except (URLError, TimeoutError) as error:
            raise CheckError(f'{url}: {error}') from error

    def json(self, url, pages=MAX_PAGES):
        """GET a JSON document; a list follows the Link header for up to pages pages."""
        url = url if url.startswith('https://') else API + url
        items = []
        for _ in range(pages):
            with self._open(url, 'application/vnd.github+json') as response:
                data = json.load(response)
                link = response.headers.get('Link')
            if not isinstance(data, list):
                return data
            items.extend(data)
            url = _next_link(link)
            if not url:
                return items
        if pages == MAX_PAGES:
            raise CheckError(f'{url}: more than {MAX_PAGES} pages')
        return items

    def file(self, repository, ref, path):
        url = f'{API}/repos/{repository}/contents/{path}?ref={quote(ref, safe="")}'
        with self._open(url, 'application/vnd.github.raw') as response:
            return response.read().decode()


# Checks ---------------------------------------------------------------------

@dataclass
class Pin:
    component: Component
    version: str
    path: str
    line: int
    # How the pin reaches machines when another pin brings it, such as
    # "bundled with K3s v1.37.2+k3s1".
    via: str = ''

    @property
    def label(self):
        return f'{self.component.name} {self.version}'

    @property
    def modules(self):
        if not self.component.major_suffix:
            return self.component.modules
        major = parse_version(self.version).numbers[0]
        return tuple(module + (f'/v{major}' if major >= 2 else '') for module in self.component.modules)


@dataclass
class Advisory:
    ghsa: str
    severity: str
    summary: str
    url: str
    score: float | None
    # (package name, vulnerable range, patched versions)
    ranges: list
    repository: str = ''

    def fixed_in(self, matched):
        fixes = sorted({patched for _, _, patched in matched if patched})
        return ', '.join(fixes) or 'no release yet'


@dataclass
class Finding:
    pin: Pin
    advisory: Advisory
    ranges: list
    readable: bool = True


@dataclass
class Update:
    component: Component
    current: str
    version: str
    published: str
    review: bool
    # Every file that the update changes.
    paths: list


@dataclass
class Result:
    pins: list
    findings: list = field(default_factory=list)
    updates: list = field(default_factory=list)


def read_pins(root=ROOT):
    pins = []
    for component in COMPONENTS:
        for location in component.locations:
            text = (root / location.path).read_text()
            matches = list(re.finditer(location.pattern, text, re.M))
            if not matches and location.optional:
                continue
            if len(matches) != 1 or not parse_version(matches[0][1]):
                raise CheckError(f'{location.path}: expected one {component.name} version, found '
                                 + (', '.join(match[1] for match in matches) or 'none'))
            match = matches[0]
            pins.append(Pin(component, match[1], location.path, text.count('\n', 0, match.start(1)) + 1))
    return pins


def flux_controllers(root=ROOT):
    found = FLUX_COMPONENTS.findall((root / BOOTSTRAP).read_text())
    if len(found) != 1:
        raise CheckError(f'{BOOTSTRAP}: expected one flux install --components list')
    return found[0].split(',')


def bundled_pins(upstream, k3s, traefik_pinned):
    """The components that a K3s release brings, at the K3s pin's line."""
    pins = []
    for image, tag in BUNDLED_IMAGE.findall(upstream.file('k3s-io/k3s', k3s.version, K3S_IMAGES)):
        component = BUNDLED.get(image)
        if component and not (traefik_pinned and component.name == TRAEFIK.name) and parse_version(tag):
            pins.append(Pin(component, tag, k3s.path, k3s.line, f'bundled with K3s {k3s.version}'))
    if not any(pin.component.name == TRAEFIK.name for pin in pins) and not traefik_pinned:
        raise CheckError(f'K3s {k3s.version} lists no Traefik image in {K3S_IMAGES}')
    return pins


def controller_pins(upstream, flux, controllers):
    """The Flux controllers that `flux install --version` deploys."""
    pins = []
    for name in controllers:
        text = upstream.file('fluxcd/flux2', flux.version, f'manifests/bases/{name}/kustomization.yaml')
        versions = set(re.findall(rf'/fluxcd/{re.escape(name)}/releases/download/(v[^/\s]+)/', text))
        if len(versions) != 1:
            raise CheckError(f'Flux {flux.version} does not name one {name} release')
        component = Component(name, 'fluxcd/' + name, ('github.com/fluxcd/' + name,))
        pins.append(Pin(component, versions.pop(), flux.path, flux.line, f'deployed by Flux {flux.version}'))
    return pins


def _score(data):
    severities = data.get('cvss_severities') or {}
    for entry in (severities.get('cvss_v4'), severities.get('cvss_v3'), data.get('cvss')):
        if entry and entry.get('score'):
            return float(entry['score'])
    return None


def _advisory(data, repository=''):
    ranges = [((entry.get('package') or {}).get('name') or '', entry.get('vulnerable_version_range') or '',
               entry.get('first_patched_version') or entry.get('patched_versions') or '')
              for entry in data.get('vulnerabilities') or []]
    return Advisory(data['ghsa_id'], (data.get('severity') or 'unknown').lower(), data.get('summary') or '',
                    data.get('html_url') or '', _score(data), ranges, repository)


def advisories(upstream, pins):
    """Advisories by GHSA ID. Reviewed database entries replace repository ones:
    they use the package's own version scheme."""
    found = {}
    for repository in sorted({pin.component.upstream for pin in pins}):
        for data in upstream.json(f'/repos/{repository}/security-advisories?'
                                  + urlencode({'state': 'published', 'per_page': 100})):
            if not data.get('withdrawn_at'):
                found[data['ghsa_id']] = _advisory(data, repository)
    modules = sorted({module for pin in pins for module in pin.modules if '/' in module})
    for start in range(0, len(modules), 20):
        query = urlencode({'type': 'reviewed', 'ecosystem': 'go', 'affects': ','.join(modules[start:start + 20]),
                           'per_page': 100})
        for data in upstream.json('/advisories?' + query):
            if not data.get('withdrawn_at'):
                repository = found[data['ghsa_id']].repository if data['ghsa_id'] in found else ''
                found[data['ghsa_id']] = _advisory(data, repository)
    return found


def _applies(package, pin, advisory):
    if package in pin.modules:
        return True
    # A repository's own advisory may name no package, or a non-Go one, but an
    # entry for another Go module (fluxcd/flux2 lists its controllers) is that
    # module's.
    return advisory.repository == pin.component.upstream and '/' not in package.strip('/')


def evaluate(pins, found):
    findings = []
    for pin in pins:
        version = parse_version(pin.version)
        for advisory in found.values():
            matched, unreadable = [], []
            for entry in advisory.ranges:
                if not _applies(entry[0], pin, advisory):
                    continue
                covered = in_range(version, entry[1])
                if covered:
                    matched.append(entry)
                elif covered is None:
                    unreadable.append(entry)
            if matched:
                findings.append(Finding(pin, advisory, matched))
            elif unreadable:
                findings.append(Finding(pin, advisory, unreadable, readable=False))
    return findings


def _releases(upstream, repository):
    releases = []
    for release in upstream.json(f'/repos/{repository}/releases?per_page=100', pages=1):
        version = parse_version(release.get('tag_name') or '')
        if version and not version.pre and not release.get('draft') and not release.get('prerelease'):
            releases.append((version, release['tag_name'], (release.get('published_at') or '')[:10]))
    return releases


def updates(upstream, pins):
    """Newer releases of the components that this repository pins itself."""
    found, channels, releases = [], None, {}
    direct = {}
    for pin in pins:
        if not pin.via:
            direct.setdefault((pin.component.name, pin.version), pin)
    for pin in direct.values():
        component, current = pin.component, parse_version(pin.version)
        line = current.numbers[:2]
        if component.name == 'K3s':
            channels = channels or {channel['name']: channel.get('latest')
                                    for channel in upstream.json(K3S_CHANNELS)['data']}
            tags = {channels.get('v%d.%d' % line), channels.get('stable')}
            candidates = [(parse_version(tag), tag, '') for tag in tags if tag and parse_version(tag)]
        else:
            if component.upstream not in releases:
                releases[component.upstream] = _releases(upstream, component.upstream)
            candidates = releases[component.upstream]
        newer = [candidate for candidate in candidates if compare(candidate[0], current) > 0]
        if component.calendar:
            groups = [(newer, False)]
        else:
            groups = [([c for c in newer if c[0].numbers[:2] == line], False),
                      ([c for c in newer if c[0].numbers[:2] != line], True)]
        paths = list(dict.fromkeys([p.path for p in pins if p.component is component and not p.via]
                                   + list(component.together)))
        for group, review in groups:
            if group:
                _, tag, published = max(group, key=lambda candidate: cmp_to_key(compare)(candidate[0]))
                found.append(Update(component, pin.version, tag, published, review, paths))
    return found


def check(upstream, root=ROOT):
    pins = read_pins(root)
    by_name = {pin.component.name: pin for pin in pins}
    traefik_pinned = TRAEFIK.name in by_name
    pins += bundled_pins(upstream, by_name['K3s'], traefik_pinned)
    pins += controller_pins(upstream, by_name['Flux'], flux_controllers(root))
    result = Result(pins)
    result.findings = evaluate(pins, advisories(upstream, pins))
    result.updates = updates(upstream, pins)
    return result


# Reports --------------------------------------------------------------------

LEVEL = {'critical': 'error', 'high': 'error', 'medium': 'warning', 'moderate': 'warning', 'low': 'note'}
SEVERITY_SCORE = {'critical': 9.5, 'high': 8.0, 'medium': 5.5, 'moderate': 5.5, 'low': 2.0}
ORDER = tuple(SEVERITY_SCORE)


def _where(pin):
    return f'`{pin.path}:{pin.line}`' + (f' ({pin.via})' if pin.via else '')


def _ranges(entries):
    return '; '.join(f'`{range_}`' for _, range_, _ in entries)


def markdown(result):
    lines = ['## Upstream components', '',
             '| Component | Pinned | Where | Advisories | Newer release |', '|---|---|---|---|---|']
    for pin in result.pins:
        severities = [f.advisory.severity for f in result.findings if f.pin is pin and f.readable]
        covered = 'none'
        if severities:
            order = sorted(set(severities), key=lambda s: ORDER.index(s) if s in ORDER else len(ORDER))
            covered = f'{len(severities)} (' + ', '.join(f'{severities.count(s)} {s}' for s in order) + ')'
        newer = [f'`{u.version}`' + (' (review)' if u.review else '') for u in result.updates
                 if u.component is pin.component and u.current == pin.version]
        lines.append(f'| {pin.component.name} | `{pin.version}` | {_where(pin)} | {covered} '
                     f'| {", ".join(newer) or ("-" if pin.via else "none")} |')
    covered = [f for f in result.findings if f.readable]
    if covered:
        lines += ['', '### Advisories that cover a pinned version', '']
        lines += [f'- **{f.pin.label}**: [{f.advisory.ghsa}]({f.advisory.url}) ({f.advisory.severity}) '
                  f'{f.advisory.summary}. Range {_ranges(f.ranges)}; fixed in {f.advisory.fixed_in(f.ranges)}.'
                  for f in covered]
    unreadable = [f for f in result.findings if not f.readable]
    if unreadable:
        lines += ['', '### Advisories whose range could not be read', '',
                  'Check these by hand; the version range does not parse.', '']
        lines += [f'- **{f.pin.label}**: [{f.advisory.ghsa}]({f.advisory.url}) range {_ranges(f.ranges)}'
                  for f in unreadable]
    notes = sorted({f'{pin.component.name}: {pin.component.note}' for pin in result.pins if pin.component.note})
    if notes:
        lines += ['', *[f'> {note}' for note in notes]]
    return '\n'.join(lines) + '\n'


def updates_markdown(result):
    if not result.updates:
        return ''
    lines = ['Newer upstream releases exist for components that Control Center pins outside Dependabot '
             '(`tools/upstream-check.py`). A patch stays on the pinned minor line; **review** marks a new minor '
             'or major line that needs a compatibility check first.', '',
             '| Component | Pinned | Newer | Published | Kind | Change together |', '|---|---|---|---|---|---|']
    for update in result.updates:
        kind = 'review' if update.review else ('release' if update.component.calendar else 'patch')
        files = ', '.join(f'`{path}`' for path in update.paths)
        lines.append(f'| {update.component.name} | `{update.current}` | `{update.version}` | '
                     f'{update.published or "-"} | {kind} | {files} |')
    return '\n'.join(lines) + '\n'


def sarif(result):
    rules, results = {}, []
    for finding in result.findings:
        advisory, pin = finding.advisory, finding.pin
        level = LEVEL.get(advisory.severity, 'warning') if finding.readable else 'warning'
        score = advisory.score or SEVERITY_SCORE.get(advisory.severity, 5.5)
        rules.setdefault(advisory.ghsa, {
            'id': advisory.ghsa,
            'shortDescription': {'text': advisory.summary or advisory.ghsa},
            'helpUri': advisory.url,
            'help': {'text': f'{advisory.summary}\n{advisory.url}',
                     'markdown': f'[{advisory.ghsa}]({advisory.url}): {advisory.summary}'},
            'defaultConfiguration': {'level': level},
            'properties': {'security-severity': f'{score:.1f}', 'tags': ['security', 'upstream']},
        })
        if finding.readable:
            text = (f'{pin.label}{" (" + pin.via + ")" if pin.via else ""} is in the range of {advisory.ghsa} '
                    f'({advisory.severity}): {_ranges(finding.ranges)}. Fixed in {advisory.fixed_in(finding.ranges)}.')
        else:
            text = (f'{pin.label}{" (" + pin.via + ")" if pin.via else ""}: the range of {advisory.ghsa} '
                    f'({_ranges(finding.ranges)}) could not be read; check it by hand.')
        results.append({'ruleId': advisory.ghsa, 'level': level, 'message': {'text': text},
                        'locations': [{'physicalLocation': {
                            'artifactLocation': {'uri': pin.path, 'uriBaseId': '%SRCROOT%'},
                            'region': {'startLine': pin.line}}}]})
    return {'$schema': 'https://json.schemastore.org/sarif-2.1.0.json', 'version': '2.1.0', 'runs': [{
        'tool': {'driver': {'name': 'Control Center upstream check',
                            'informationUri': 'https://github.com/livepeer/control-center/blob/main/tools/upstream-check.py',
                            'rules': list(rules.values())}},
        'results': results}]}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--summary', type=Path, metavar='FILE', help='append the Markdown report here instead of stdout')
    parser.add_argument('--sarif', type=Path, metavar='FILE', help='write advisory results as SARIF')
    parser.add_argument('--updates', type=Path, metavar='FILE', help='write the available updates as Markdown')
    args = parser.parse_args(argv)
    try:
        result = check(Upstream(default_token()))
    except (CheckError, OSError, ValueError, KeyError) as error:
        print(f'upstream check failed: {error}', file=sys.stderr)
        return 2
    report = markdown(result)
    if args.summary:
        with args.summary.open('a') as summary:
            summary.write(report)
    else:
        sys.stdout.write(report)
    if args.sarif:
        args.sarif.write_text(json.dumps(sarif(result), indent=2) + '\n')
    if args.updates:
        args.updates.write_text(updates_markdown(result))
    for finding in result.findings:
        state = 'covered by' if finding.readable else 'unreadable range in'
        print(f'{finding.pin.label}: {state} {finding.advisory.ghsa}', file=sys.stderr)
    return 1 if result.findings else 0


if __name__ == '__main__':
    sys.exit(main())
