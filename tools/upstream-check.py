#!/usr/bin/env python3
"""Check the third-party components that Control Center pins outside Dependabot.

Dependabot updates Go modules, npm packages, GitHub Actions and Dockerfile base
images. It does not see the K3s, Flux and gVisor releases that
runtime/bootstrap-livepeer.sh installs on machines, the K3s upgrade image that
machines upgrade to, the cloudflared release the tunnels run, the System
Upgrade Controller, NVIDIA device plugin and dcgm-exporter images in the machine
bundle, the
Flux controllers that the bootstrap installs (FLUX_COMPONENTS), or the services
that K3s bundles, such as Traefik (BUNDLED lists which). This tool reads those
pins from the working tree and asks upstream two questions:

- Does a published security advisory cover a pinned version? It reads each
  upstream repository's own advisories, which can appear there days before
  GitHub's advisory database or the Go vulnerability database lists them, or
  never reach either. It also reads GitHub's reviewed advisories for each
  component's Go module.
- Is there a newer release, and does it stay on the pinned minor line (a patch)
  or need a compatibility review? A date-versioned release, such as gVisor's,
  has no minor line and is listed as a release.

The Markdown report goes to stdout, or is appended to --summary. --sarif writes
one code scanning result per advisory and pin it covers, at the pin's line.
--updates writes the available updates as Markdown, an empty file when there
are none.

Exit status: 0 when no advisory covers a pin, 1 when one does or an advisory's
version range cannot be read, 2 when the check could not finish. When only the
newer releases cannot be read, the report and --sarif are still written, but
not --updates, and the status is 2. An advisory
that was checked by hand and does not apply can be listed in IGNORED, below.

Everything is read strictly. A pin, a bundled image, a Flux controller release,
a K3s release channel or a release list that cannot be read stops the check; an
advisory range that cannot be read is reported, to be checked by hand. Neither
is taken to mean "not affected" or "no update". A pin with an image digest
names its release only in its tag, while the digest decides what runs, so the
digest must be that tag's image in its registry. Likewise a Flux controller's
release is the one whose Deployment Flux installs, so a kustomization on the
way that could change its image stops the check.

Set GITHUB_TOKEN or GH_TOKEN for GitHub's authenticated rate limit; the token
needs no scopes.
"""
import argparse
from dataclasses import dataclass, field
from functools import cmp_to_key
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from typing import NamedTuple
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode
from urllib.request import Request, urlopen

try:
    import yaml
except ImportError:
    print('upstream check failed: it needs PyYAML from tools/requirements.txt; see "Run it locally" in '
          'docs/development.md', file=sys.stderr)
    sys.exit(2)


ROOT = Path(__file__).resolve().parents[1]
API = 'https://api.github.com'
K3S_CHANNELS = 'https://update.k3s.io/v1-release/channels'
DOCKER_AUTH = 'https://auth.docker.io/token'
DOCKER_REGISTRY = 'https://registry-1.docker.io'
# Registries other than Docker Hub that pinned images come from, by the host
# that image names start with: the token endpoint, its service and the API.
REGISTRIES = {'nvcr.io': ('https://nvcr.io/token', 'registry', 'https://nvcr.io')}
MANIFEST_TYPES = ', '.join(('application/vnd.oci.image.index.v1+json',
                            'application/vnd.docker.distribution.manifest.list.v2+json',
                            'application/vnd.oci.image.manifest.v1+json',
                            'application/vnd.docker.distribution.manifest.v2+json'))
DIGEST = re.compile(r'sha256:[0-9a-f]{64}')
BOOTSTRAP = 'runtime/bootstrap-livepeer.sh'
K3S_UPGRADE_IMAGE = 'runtime/config/k3s-upgrade-image'
SUC = 'api/internal/controlplane/machineconfig/templates/system/upgrade-controller/suc.yaml'
GPU_DEVICE_PLUGIN = 'api/internal/controlplane/machineconfig/gpu/device-plugin.yaml'
GPU_EXPORTER = 'api/internal/controlplane/machineconfig/telemetry/gpu/gpu-exporter.yaml'
MAX_PAGES = 20

# Advisories checked by hand that do not apply to a pin, by GHSA ID, component
# name and pinned version, with the reason. They are listed in the report but do
# not fail the check. An entry stops matching when the pin moves, so the next
# version is checked again.
IGNORED = {
    # ('GHSA-xxxx-xxxx-xxxx', 'K3s', 'v1.37.3+k3s2'): 'fixed in +k3s2, see its release notes',
}

# Package names that advisories use for Go itself. Traefik's own advisories
# list it when a release only rebuilds with a fixed Go. Such an entry's range is
# in Go's versions, such as "< 1.23.8", which say nothing about a component's
# own version, so it is not read against the pin.
STANDARD_LIBRARY = {'go', 'golang', 'stdlib', 'toolchain', 'golang/go', 'github.com/golang/go',
                    'the go programming language', 'go programming language'}


class CheckError(Exception):
    pass


# What an unreachable or changed upstream raises.
FAILURES = (CheckError, OSError, ValueError, KeyError)


@dataclass(frozen=True)
class Location:
    path: str
    # Matched against the whole file, without comments, in multiline mode; it
    # must match once, and group 1 is the version.
    pattern: str = ''
    # For an image reference: its Docker Hub repository, or its name in one of
    # REGISTRIES. Group 2 of pattern is then the image's digest, if it has one,
    # which must be the tag's.
    image: str = ''
    # Instead of pattern: given the tree's root, returns the Pin's fields
    # (version and line, and image, tag and digest for a digest), or None when
    # the file pins nothing.
    reader: object = None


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
    # Its own advisories give the fix on each release line as an upper bound
    # alone, such as "< v1.27.5+k3s1" beside "< v1.28.1+k3s1" (_on_line).
    fixes_per_line: bool = False


# The Traefik pin -----------------------------------------------------------
#
# Traefik comes with K3s unless runtime/config/traefik.yaml sets its image.
# The file is read with a YAML parser, as Helm reads it, because a value that
# a pattern misses would silently leave the bundled Traefik checked instead.

TRAEFIK_CONFIG = 'runtime/config/traefik.yaml'
# Where else Traefik or Flux could be configured or replaced on machines: the
# bootstrap's files and the machine bundle that Flux applies. No file there but
# traefik.yaml may hold a HelmChartConfig or name a Traefik image, and none may
# name a Flux image (check_flux_overlay).
HELM_CONFIG_DIRECTORIES = ('runtime', 'api/internal/controlplane/machineconfig')


def _image_reference(name):
    """A pattern for an image whose name, the last part of its path, matches
    name: with a tag or a digest anywhere, or without either as an image
    field's value, such as `image: traefik`, which Kubernetes pulls as :latest.
    Compile it with re.M."""
    path = rb'(?:[\w.-]+/)*(?:' + name + rb')'
    return (rb'(?<![\w.-])' + path + rb'(?::\w[\w.-]*|@sha256:)'
            rb'|(?i:\bimage)["\']?[ \t]*[:=][ \t]*["\']?' + path + rb'["\']?(?=[ \t]*(?:[,}\]#]|$))')


# An image whose name has traefik in it, such as rancher/mirrored-library-traefik.
# The part of the name with traefik in it has no dot, unlike a service's host
# name before its port, such as traefik.kube-system.svc.cluster.local:8080.
OTHER_TRAEFIK = re.compile(rb'HelmChartConfig|' + _image_reference(rb'[\w-]*traefik[\w-]*'), re.M)
# The HelmChartConfig spec fields that K3s reads; valuesSecrets would bring
# values this check cannot see.
SPEC_KEYS = {'valuesContent', 'failurePolicy'}
TRAEFIK_REPOSITORY = re.compile(r'(?:docker\.io/)?(?:library/|rancher/mirrored-library-)?traefik')
# The chart's image values; any other key under image stops the check.
IMAGE_KEYS = {'registry', 'repository', 'tag', 'digest', 'pullPolicy'}
MERGE = 'tag:yaml.org,2002:merge'


class StrictLoader(yaml.SafeLoader):
    """A safe loader that refuses a key given twice in one mapping.

    YAML forbids it, and PyYAML would otherwise keep the last value without a
    word, where another parser may keep the first.
    """

    def construct_mapping(self, node, deep=False):
        seen = set()
        for key_node, _ in node.value:
            if key_node.tag == MERGE:
                continue
            key = self.construct_object(key_node, deep=True)
            try:
                duplicate = key in seen
                seen.add(key)
            except TypeError:
                continue  # an unhashable key, which SafeLoader refuses itself
            if duplicate:
                raise yaml.constructor.ConstructorError(None, None, f'found the key {key!r} twice', key_node.start_mark)
        return super().construct_mapping(node, deep)


def _child(node, key):
    """The value node for key in a mapping node, following merge keys."""
    if not isinstance(node, yaml.MappingNode):
        return None
    merged = []
    for key_node, value_node in node.value:
        if key_node.tag == MERGE:
            merged += value_node.value if isinstance(value_node, yaml.SequenceNode) else [value_node]
        elif isinstance(key_node, yaml.ScalarNode) and key_node.value == key:
            return value_node
    return next((found for found in (_child(other, key) for other in merged) if found is not None), None)


def _load(text, what):
    try:
        return list(yaml.load_all(text, Loader=StrictLoader)), list(yaml.compose_all(text, Loader=StrictLoader))
    except yaml.YAMLError as error:
        raise CheckError(f'{what} is not valid YAML: ' + ' '.join(str(error).split())) from error


def _files(root, directories):
    """The files under directories: those git tracks in a checkout, so that
    build output and caches do not count, or else every file."""
    try:
        listed = subprocess.run(['git', '-C', str(root), 'ls-files', '-z', '--', *directories],
                                capture_output=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        listed = None
    if listed and listed.returncode == 0 and (root / '.git').exists():
        return [root / name for name in sorted(filter(None, listed.stdout.decode().split('\0')))]
    return sorted(path for directory in directories for path in (root / directory).rglob('*'))


def _no_traefik_image(data, what, why):
    """Stops the check where decoded YAML names a Traefik image. It is read as
    JSON, so that an escape does not hide one."""
    try:
        found = OTHER_TRAEFIK.search(json.dumps(data, default=str).encode())
    except (TypeError, ValueError) as error:
        raise CheckError(f'{TRAEFIK_CONFIG}: cannot read {what}: {error}') from error
    if found:
        raise CheckError(f'{TRAEFIK_CONFIG}: {what} has {found[0].decode(errors="replace")}, {why}')


def read_traefik(root):
    """The Traefik release that runtime/config/traefik.yaml sets, its line and
    any image digest, or None when it sets no image, so K3s's bundled Traefik
    runs.

    The file must hold the one HelmChartConfig that K3s applies to its Traefik
    chart, traefik in kube-system. Nothing else in it, no value of the chart
    but image, and no other file that reaches machines may hold a
    HelmChartConfig or name a Traefik image. Anything
    else that it does to the image stops the check: values from elsewhere, an
    image that is not a mapping, a key the chart does not have, a repository
    that is not Traefik, or a tag that is missing or not a version.
    """
    for path in _files(root, HELM_CONFIG_DIRECTORIES):
        name = path.relative_to(root).as_posix()
        if name != TRAEFIK_CONFIG and path.is_file() and not path.is_symlink():
            found = OTHER_TRAEFIK.search(path.read_bytes())
            if found:
                raise CheckError(f'{name} has {found[0].decode(errors="replace")}; this check reads Traefik\'s '
                                 f'image only from {TRAEFIK_CONFIG}')
    documents, nodes = _load((root / TRAEFIK_CONFIG).read_text(), TRAEFIK_CONFIG)
    configs = [(document, node) for document, node in zip(documents, nodes)
               if isinstance(document, dict) and document.get('kind') == 'HelmChartConfig']
    if len(configs) != 1 or not isinstance(configs[0][0].get('metadata'), dict) \
            or (configs[0][0]['metadata'].get('name'), configs[0][0]['metadata'].get('namespace')) != ('traefik', 'kube-system'):
        raise CheckError(f'{TRAEFIK_CONFIG}: expected one HelmChartConfig, traefik in kube-system, found '
                         + (', '.join(json.dumps(document.get('metadata'), default=str) for document, _ in configs) or 'none'))
    # K3s applies every document in the file, such as its NetworkPolicy, so no
    # other may name a Traefik image either.
    for other in documents:
        if other is not None and other is not configs[0][0]:
            kind = other.get('kind') if isinstance(other, dict) else type(other).__name__
            _no_traefik_image(other, f'the {kind} beside the HelmChartConfig', 'and K3s applies it too')
    document, node = configs[0]
    spec = document.get('spec')
    unknown = sorted(map(str, set(spec) - SPEC_KEYS)) if isinstance(spec, dict) else []
    if unknown:
        raise CheckError(f'{TRAEFIK_CONFIG}: spec has fields this check does not read: ' + ', '.join(unknown))
    content = spec.get('valuesContent') if isinstance(spec, dict) else None
    if not isinstance(content, str):
        raise CheckError(f'{TRAEFIK_CONFIG}: spec.valuesContent must be a string of Helm values')
    content_node = _child(_child(node, 'spec'), 'valuesContent')
    # Only a literal block keeps its lines, so that a line in it is a line of
    # the file. In any other style the tag is placed at valuesContent.
    literal = content_node.style == '|'
    first = content_node.start_mark.line + 1
    loaded, value_nodes = _load(content, f'{TRAEFIK_CONFIG} valuesContent')
    if len(loaded) > 1 or not isinstance(loaded[0] if loaded else {}, (dict, type(None))):
        raise CheckError(f'{TRAEFIK_CONFIG}: valuesContent must be one mapping of Helm values')
    values = (loaded[0] if loaded else None) or {}
    # The chart also runs the images of other values, such as
    # deployment.additionalContainers and deployment.initContainers.
    _no_traefik_image({key: value for key, value in values.items() if key != 'image'},
                      'valuesContent outside image', 'and the chart can run it too')
    # The chart takes its image from these instead of image when they are set:
    # Traefik Hub's, a registry's OCI metadata, or Azure's.
    other = [key for key in ('hub', 'oci_meta') if key in values]
    if 'global' in values and (not isinstance(values['global'], dict) or 'azure' in values['global']):
        other.append('global.azure')
    if other:
        raise CheckError(f'{TRAEFIK_CONFIG}: {", ".join(other)} can choose the chart\'s image; '
                         'this check reads only image')
    if 'image' not in values:
        return None
    image = values['image']
    if not isinstance(image, dict):
        raise CheckError(f'{TRAEFIK_CONFIG}: image must be a mapping of the chart\'s image values')
    unknown = sorted(map(str, set(image) - IMAGE_KEYS))
    if unknown:
        raise CheckError(f'{TRAEFIK_CONFIG}: image has keys this check does not read: ' + ', '.join(unknown))
    for key in sorted(set(image) - {'pullPolicy'}):
        if not isinstance(image[key], str):
            raise CheckError(f'{TRAEFIK_CONFIG}: image.{key} must be a string')
    if 'repository' in image and not TRAEFIK_REPOSITORY.fullmatch(image['repository']):
        raise CheckError(f'{TRAEFIK_CONFIG}: {image["repository"]} is not a Traefik image')
    # Tags and digests are read as Docker Hub's.
    if image.get('registry', 'docker.io') != 'docker.io':
        raise CheckError(f'{TRAEFIK_CONFIG}: image.registry {image["registry"]} is not Docker Hub, '
                         'whose images this check reads')
    tag = image.get('tag', '')
    version, _, digest = tag.partition('@')
    if version != version.strip() or not parse_version(version):
        raise CheckError(f'{TRAEFIK_CONFIG}: expected a Traefik version in image.tag, found '
                         + (json.dumps(tag) if tag else 'none'))
    # The chart pulls image.digest when it is set, and a digest after the tag
    # decides the image as well; the tag alone then only names a release.
    digests = sorted({digest, image.get('digest', '')} - {''})
    if len(digests) > 1:
        raise CheckError(f'{TRAEFIK_CONFIG}: image.tag and image.digest name different digests')
    digest = digests[0] if digests else ''
    if digest and not DIGEST.fullmatch(digest):
        raise CheckError(f'{TRAEFIK_CONFIG}: expected a sha256 image digest, found {json.dumps(digest)}')
    if digest and 'repository' not in image:
        raise CheckError(f'{TRAEFIK_CONFIG}: image.repository must be set to check the digest of image.tag')
    repository = image.get('repository', '').removeprefix('docker.io/')
    tag_node = _child(_child(value_nodes[0], 'image'), 'tag')
    return {'version': version, 'line': first + (tag_node.start_mark.line + 1 if literal and tag_node else 0),
            'image': (repository if '/' in repository else 'library/' + repository) if digest else '',
            'tag': version, 'digest': digest}


def read_k3s_upgrade_image(root):
    """The K3s release that machines upgrade to. The System Upgrade Controller
    runs the rancher/k3s-upgrade image named in runtime/config/k3s-upgrade-image
    by its release and digest; the image's tag spells the release with a -."""
    text = (root / K3S_UPGRADE_IMAGE).read_text()
    found = re.fullmatch(r'(v\S+) (rancher/k3s-upgrade)@(sha256:[0-9a-f]{64})\n?', text)
    if not found or not parse_version(found[1]):
        raise CheckError(f'{K3S_UPGRADE_IMAGE}: expected a K3s release and a rancher/k3s-upgrade image digest, found '
                         + json.dumps(text[:200]))
    return {'version': found[1], 'line': 1, 'image': found[2], 'tag': found[1].replace('+', '-'), 'digest': found[3]}


TRAEFIK = Component(
    'Traefik', 'traefik/traefik', ('github.com/traefik/traefik',),
    (Location(TRAEFIK_CONFIG, reader=read_traefik),),
    together=('.github/workflows/ci.yml',), major_suffix=True)

COMPONENTS = (
    # The bootstrap's release is the one new machines install; the others
    # upgrade to the upgrade image's. Both are checked, and the bundled
    # components are read from the bootstrap's.
    Component('K3s', 'k3s-io/k3s', ('github.com/k3s-io/k3s', 'k3s-io/k3s'),
              (Location(BOOTSTRAP, r"^K3S_VERSION='([^']+)'$"),
               Location(K3S_UPGRADE_IMAGE, reader=read_k3s_upgrade_image)),
              together=('runtime/tests/test_bootstrap.py',), fixes_per_line=True),
    Component('Flux', 'fluxcd/flux2', ('github.com/fluxcd/flux2', 'github.com/fluxcd/flux2/v2'),
              (Location(BOOTSTRAP, r"^FLUX_VERSION='([^']+)'$"),)),
    Component('gVisor', 'google/gvisor', ('gvisor.dev/gvisor',),
              (Location(BOOTSTRAP, r"^GVISOR_VERSION='([^']+)'$"),), calendar=True,
              together=('runtime/gvisor/nvidia-drivers.json',),
              note='gVisor publishes no security advisories; only its release notes show security fixes. '
                   'If nvidia-drivers.json loses driver versions, first check the machine list for machines that use them.'),
    # GPU machines run only its nvidia-cdi-hook, from the archive whose SHA-256
    # NVIDIA_TOOLKIT_SHA256 pins beside the version.
    Component('NVIDIA Container Toolkit', 'NVIDIA/nvidia-container-toolkit',
              ('github.com/NVIDIA/nvidia-container-toolkit',),
              (Location(BOOTSTRAP, r"^NVIDIA_TOOLKIT_VERSION='([^']+)'$"),),
              note='Update NVIDIA_TOOLKIT_SHA256 with it; tools/nvidia-toolkit-pin.py checks the pair.'),
    # Privileged on GPU machines, from the machine bundle's GPU workloads.
    Component('NVIDIA device plugin', 'NVIDIA/k8s-device-plugin', ('github.com/NVIDIA/k8s-device-plugin',),
              (Location(GPU_DEVICE_PLUGIN, r'^\s+image: nvcr\.io/nvidia/k8s-device-plugin:([^\s@]+)(?:@(\S+))?\s*$',
                        image='nvcr.io/nvidia/k8s-device-plugin'),),
              note='Check its settings against docs/gpu-validation.md before updating it.'),
    # Privileged on GPU machines too, as a normal user, from their telemetry.
    Component('NVIDIA dcgm-exporter', 'NVIDIA/dcgm-exporter', ('github.com/NVIDIA/dcgm-exporter',),
              (Location(GPU_EXPORTER, r'^\s+image: &dcgm-exporter nvcr\.io/nvidia/k8s/dcgm-exporter:([^\s@]+)(?:@(\S+))?\s*$',
                        image='nvcr.io/nvidia/k8s/dcgm-exporter'),),
              note='Releases have renamed metrics: check gpu-counters.csv, telemetry_read.go and the Machine detail '
                   'dashboard against its default-counters.csv.'),
    Component('cloudflared', 'cloudflare/cloudflared', ('github.com/cloudflare/cloudflared',),
              (Location('runtime/services/Dockerfile.tunnel',
                        r'/cloudflare/cloudflared/releases/download/([^/\s]+)/cloudflared-linux-amd64'),
               Location('deploy/compose.yaml', r'^\s+image: cloudflare/cloudflared:([^\s@]+)(?:@(\S+))?\s*$',
                        image='cloudflare/cloudflared')),
              together=('.github/workflows/ci.yml', 'api/internal/controlplane/tunnel/ingress_cli_test.go'),
              calendar=True),
    Component('System Upgrade Controller', 'rancher/system-upgrade-controller',
              ('github.com/rancher/system-upgrade-controller',),
              (Location(SUC, r'^\s+image: rancher/system-upgrade-controller:([^\s@]+)(?:@(\S+))?\s*$',
                        image='rancher/system-upgrade-controller'),),
              together=('api/internal/controlplane/machineconfig/bundle_test.go',)),
    TRAEFIK,
)

# The images in K3s's airgap image list that run on machines as services
# (servicelb is disabled in runtime/config/k3s.yaml), by image name. Not read:
# klipper-helm, which runs the install job of K3s's Traefik chart, the pause
# and busybox images, which pods and local volumes start from, and what K3s
# builds in, such as Kubernetes, containerd and runc.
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
# The controllers that apply_flux installs, with no other flag that changes
# what is installed, as runtime/tests/test_bootstrap.py checks.
FLUX_COMPONENTS = re.compile(r"^FLUX_COMPONENTS='([^']*)'$", re.M)
# The bootstrap's kustomization over what `flux install` exports.
FLUX_OVERLAY = 'runtime/manifests/flux'
# What a kustomization on a Flux controller's way may hold; anything else, such
# as images or replacements, could change which image runs.
KUSTOMIZATION_KEYS = {'apiVersion', 'kind', 'resources', 'transformers', 'patches'}
PATCH_KEYS = {'target', 'patch', 'path'}
# A JSON patch that copies or moves a value can bring another container's image.
PATCH_OPERATIONS = {'add', 'remove', 'replace', 'test'}
MENTIONS_IMAGE = re.compile(r'\bimage\b', re.I)
# Where a LabelTransformer may write: labels and label selectors only.
LABEL_FIELD = re.compile(r'(?:[\w.-]+(?:\[\])?/)*(?:labels|matchLabels)')
FIELD_SPEC_KEYS = {'path', 'kind', 'group', 'version', 'create'}
# The file that apply_flux exports Flux's manifests to, beside the overlay.
FLUX_EXPORT = 'flux.yaml'
GO_MODULE = re.compile(r'^module\s+"?([^\s"]+)"?\s*(?://.*)?$', re.M)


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
# A Go pseudo-version of a module with no SemVer tags, such as cloudflared's
# 0.0.0-20230313153246-f686da832f85. It names a commit, which cannot be ordered
# against a release named by date.
PSEUDO_VERSION = re.compile(r'v?0\.0\.0-\d{14}-[0-9a-f]{12}')
HOLDS = {'>=': lambda c: c >= 0, '<=': lambda c: c <= 0, '>': lambda c: c > 0,
         '<': lambda c: c < 0, '=': lambda c: c == 0}


def _ascii(text):
    """A range with \u2265 and \u2264 written as >= and <=."""
    return text.replace('\u2265', '>=').replace('\u2264', '<=')


def in_range(version, text):
    """Whether an advisory's vulnerable range covers version; None if unreadable.

    Ranges are constraints that all hold, separated by commas or spaces, such as
    ">= v3.7.0, <= v3.7.20" or "< v0.35.0 >= v0.1.0". Free text such as
    "v3.0.0 and later" is not read.
    """
    text = _ascii(text).strip()
    if PSEUDO_VERSION.search(text):
        return None
    constraints = [(operator, parse_version(bound)) for operator, bound in CONSTRAINT.findall(text)]
    leftover = CONSTRAINT.sub(' ', text).replace(',', ' ').strip()
    if constraints and not leftover and all(bound for _, bound in constraints):
        return all(HOLDS[operator](compare(version, bound)) for operator, bound in constraints)
    # Some old advisories list several upper bounds after one operator, such as
    # "<= v1.19.12+k3s1, v1.20.8+k3s1". A version newer than every one of them
    # is not covered. Anything but versions in the list makes it unreadable.
    listed = re.fullmatch(r'<=?\s*(.+)', text)
    if listed:
        named = [parse_version(token) for token in re.split(r'[\s,]+', listed[1]) if token]
        if named and all(named) and all(compare(version, bound) > 0 for bound in named):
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


def _decode(body, url):
    try:
        return json.loads(body)
    except ValueError as error:
        raise CheckError(f'{url}: not JSON: {error}') from error


def _records(data, url):
    """data, which must be a list of JSON objects, as GitHub lists things."""
    if not isinstance(data, list) or not all(isinstance(item, dict) for item in data):
        raise CheckError(f'{url}: expected a list of objects, found {json.dumps(data, default=str)[:200]}')
    return data


class Upstream:
    """Reads GitHub's REST API, K3s's release channels and image registries."""

    def __init__(self, token=None):
        self.token = token

    def _get(self, url, accept, headers=None):
        """The body and headers of a GET. Anything that stops it, also a
        connection that drops partway through the body, raises CheckError."""
        headers = {'Accept': accept, 'User-Agent': 'controlcenter-upstream-check', **(headers or {})}
        if url.startswith(API):
            headers['X-GitHub-Api-Version'] = '2022-11-28'
            if self.token:
                headers['Authorization'] = 'Bearer ' + self.token
        try:
            with urlopen(Request(url, headers=headers), timeout=30) as response:
                return response.read(), response.headers
        except HTTPError as error:
            raise CheckError(f'{url}: HTTP {error.code} {error.reason}') from error
        except (OSError, http.client.HTTPException) as error:
            raise CheckError(f'{url}: {error or type(error).__name__}') from error

    def json(self, url, pages=MAX_PAGES):
        """GET a JSON document; a list follows the Link header for up to pages pages."""
        url = url if url.startswith('https://') else API + url
        items = []
        for _ in range(pages):
            body, headers = self._get(url, 'application/vnd.github+json')
            data = _decode(body, url)
            if not isinstance(data, list):
                return data
            items.extend(data)
            url = _next_link(headers.get('Link'))
            if not url:
                return items
        if pages == MAX_PAGES:
            raise CheckError(f'{url}: more than {MAX_PAGES} pages')
        return items

    def file(self, repository, ref, path):
        url = f'{API}/repos/{repository}/contents/{path}?ref={quote(ref, safe="")}'
        return self._get(url, 'application/vnd.github.raw')[0].decode()

    def digests(self, image, tag):
        """The digests that image:tag has in its registry, Docker Hub unless the
        image starts with a host in REGISTRIES: its manifest's, and, for an
        index, the image's for each platform."""
        host, _, repository = image.partition('/')
        if host in REGISTRIES:
            auth, service, registry = REGISTRIES[host]
        elif '.' in host or ':' in host or host == 'localhost':
            raise CheckError(f'{image}: no registry API is known for {host}')
        else:
            auth, service, registry, repository = DOCKER_AUTH, 'registry.docker.io', DOCKER_REGISTRY, image
        scope = urlencode({'service': service, 'scope': f'repository:{repository}:pull'})
        token = _decode(self._get(f'{auth}?{scope}', 'application/json')[0], auth)
        if not isinstance(token, dict) or not isinstance(token.get('token'), str):
            raise CheckError(f'{auth}: no token to read {repository}')
        url = f'{registry}/v2/{repository}/manifests/{quote(tag, safe="")}'
        body, _ = self._get(url, MANIFEST_TYPES, {'Authorization': 'Bearer ' + token['token']})
        manifest = _decode(body, url)
        if not isinstance(manifest, dict):
            raise CheckError(f'{url}: not an image manifest')
        # The digest is the manifest's own hash, so it is computed, not taken
        # from a header. Attestations in an index have the platform unknown/unknown.
        found = {'sha256:' + hashlib.sha256(body).hexdigest()}
        listed = manifest.get('manifests')
        for entry in listed if isinstance(listed, list) else []:
            platform = entry.get('platform') if isinstance(entry, dict) else None
            if isinstance(platform, dict) and platform.get('os') not in (None, 'unknown') \
                    and isinstance(entry.get('digest'), str):
                found.add(entry['digest'])
        return found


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
    # An image pinned by digest: its repository (Location.image), the tag that
    # names the release, and the digest, which must be that tag's.
    image: str = ''
    tag: str = ''
    digest: str = ''

    @property
    def label(self):
        return f'{self.component.name} {self.version}'

    @property
    def modules(self):
        if not self.component.major_suffix:
            return self.component.modules
        major = parse_version(self.version).numbers[0]
        return tuple(module + (f'/v{major}' if major >= 2 else '') for module in self.component.modules)


class Range(NamedTuple):
    package: str
    vulnerable: str
    patched: str
    # The repository whose own advisory lists the entry; empty for an entry of
    # GitHub's reviewed database.
    repository: str = ''


@dataclass
class Advisory:
    ghsa: str
    severity: str
    summary: str
    url: str
    score: float | None
    ranges: list

    def fixed_in(self, matched):
        fixes = sorted({entry.patched for entry in matched if entry.patched})
        return ', '.join(fixes) or 'no release yet'


@dataclass
class Finding:
    pin: Pin
    advisory: Advisory
    ranges: list
    readable: bool = True
    # Why the advisory was found not to apply (IGNORED).
    ignored: str = ''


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
    # Why the newer releases could not be read; the advisories still stand.
    updates_error: str = ''


def _uncomment(text):
    """text without its # comments, so that a commented-out pin does not count.

    A # starts a comment at the start of a line or after a space or tab, outside
    quotes, in YAML, shell and Dockerfiles alike. Line breaks stay, so line
    numbers do not change.
    """
    lines = []
    for line in text.split('\n'):
        quote, previous, index = '', ' ', 0
        while index < len(line):
            char = line[index]
            if quote:
                if char == '\\' and quote == '"':
                    index += 1
                elif char == quote:
                    quote = ''
            elif char in '"\'' and previous in ' \t:{[,=\'"':
                quote = char
            elif char == '#' and previous in ' \t':
                # Without the spaces before it, so that a pin can end its line.
                line = line[:index].rstrip(' \t')
                break
            previous = char
            index += 1
        lines.append(line)
    return '\n'.join(lines)


def read_pins(root=ROOT):
    pins = []
    for component in COMPONENTS:
        for location in component.locations:
            if location.reader:
                found = location.reader(root)
                if found:
                    pins.append(Pin(component, path=location.path, **found))
                continue
            text = _uncomment((root / location.path).read_text())
            matches = list(re.finditer(location.pattern, text, re.M))
            if len(matches) != 1 or not parse_version(matches[0][1]):
                raise CheckError(f'{location.path}: expected one {component.name} version, found '
                                 + (', '.join(match[1] for match in matches) or 'none'))
            match = matches[0]
            line = text.count('\n', 0, match.start(1)) + 1
            digest = (match.groups()[1:2] or [None])[0] if location.image else None
            if digest and not DIGEST.fullmatch(digest):
                raise CheckError(f'{location.path}:{line}: expected a sha256 image digest, found {json.dumps(digest)}')
            pins.append(Pin(component, match[1], location.path, line,
                            image=location.image if digest else '', tag=match[1] if digest else '', digest=digest or ''))
    return pins


def flux_controllers(root=ROOT):
    """The Flux controllers that the bootstrap installs: FLUX_COMPONENTS, which
    apply_flux passes to `flux install --components`."""
    found = FLUX_COMPONENTS.findall(_uncomment((root / BOOTSTRAP).read_text()))
    if len(found) != 1:
        raise CheckError(f'{BOOTSTRAP}: expected one FLUX_COMPONENTS list, found ' + (', '.join(found) or 'none'))
    controllers = found[0].split(',')
    unreadable = [json.dumps(name) for name in controllers if not re.fullmatch(r'[a-z][a-z-]*', name)]
    if unreadable:
        raise CheckError(f'{BOOTSTRAP}: FLUX_COMPONENTS names components this check cannot read: ' + ', '.join(unreadable))
    return list(dict.fromkeys(controllers))


def _entries(kustomization, key, what):
    value = kustomization.get(key)
    if value is None:
        return []
    if not isinstance(value, list):
        raise CheckError(f'{what}: expected a list of {key}, found {json.dumps(value, default=str)[:120]}')
    return value


def _beside(name, what, read):
    """A file that a kustomization names, from its own directory."""
    if not isinstance(name, str) or not re.fullmatch(r'[\w.-]+', name) or name.startswith('.'):
        raise CheckError(f'{what}: names {json.dumps(name, default=str)[:120]}, which this check does not read')
    return read(name)


def _names_image(value):
    """Whether decoded YAML names an image field: as a key, or as a part of a
    JSON pointer such as a patch's path. Escapes are decoded by then."""
    if isinstance(value, dict):
        return any(_names_image(key) or _names_image(item) for key, item in value.items())
    if isinstance(value, list):
        return any(_names_image(item) for item in value)
    if isinstance(value, str):
        return any(part.replace('~1', '/').replace('~0', '~').lower() == 'image' for part in value.split('/'))
    return False


def _labels_only(document):
    """Whether a transformer is a LabelTransformer that writes only labels."""
    if not isinstance(document, dict) or document.get('kind') != 'LabelTransformer':
        return False
    specs = document.get('fieldSpecs')
    return isinstance(specs, list) and all(
        isinstance(spec, dict) and set(spec) <= FIELD_SPEC_KEYS and isinstance(spec.get('path'), str)
        and LABEL_FIELD.fullmatch(spec['path']) for spec in specs)


def check_kustomization(text, what, read):
    """The kustomization in text, if it cannot change a Flux controller's image.

    Flux's base for each controller and the bootstrap's overlay on what `flux
    install` exports both patch the Deployments. A patch could change the image
    without Kustomize's images field, so only what is known not to is allowed:
    patches whose text and decoded content name no image field and that do not
    copy or move a value, LabelTransformers that write only to labels, and no
    other field than resources. read(name) gives a file beside it.
    """
    documents, _ = _load(text, what)
    kustomization = documents[0] if len(documents) == 1 and isinstance(documents[0], dict) else {}
    if not isinstance(kustomization.get('resources'), list):
        raise CheckError(f'{what}: expected a kustomization with resources')
    other = sorted(set(kustomization) - KUSTOMIZATION_KEYS, key=str)
    if other:
        raise CheckError(f'{what}: sets {", ".join(map(str, other))}, which this check does not read')
    for name in _entries(kustomization, 'transformers', what):
        found, _ = _load(_beside(name, what, read), f'{what} {name}')
        if not found or not all(_labels_only(document) for document in found):
            raise CheckError(f'{what}: transformer {name} is not a LabelTransformer of labels only, '
                             'which this check does not read')
    for patch in _entries(kustomization, 'patches', what):
        if (not isinstance(patch, dict) or set(patch) - PATCH_KEYS
                or ('patch' in patch) == ('path' in patch) or not isinstance(patch.get('patch', ''), str)):
            raise CheckError(f'{what}: unexpected patch {json.dumps(patch, default=str)[:120]}')
        body = patch['patch'] if 'patch' in patch else _beside(patch['path'], what, read)
        found, _ = _load(body, f'{what} patch')
        operations = found[0] if len(found) == 1 and isinstance(found[0], list) else []
        # The text as well as what it decodes to, in case Kustomize's parser
        # reads a patch otherwise.
        if MENTIONS_IMAGE.search(body) or _names_image(found) or any(
                not isinstance(operation, dict) or operation.get('op') not in PATCH_OPERATIONS for operation in operations):
            raise CheckError(f'{what}: a patch may change an image, which this check does not read: '
                             + json.dumps(body.strip())[:160])
    return kustomization


def check_flux_overlay(root=ROOT):
    """The bootstrap's overlay must build on what `flux install` exported, and
    no other file that reaches machines may name a Flux image, as for Traefik."""
    directory, what = root / FLUX_OVERLAY, f'{FLUX_OVERLAY}/kustomization.yaml'
    overlay = check_kustomization((directory / 'kustomization.yaml').read_text(), what,
                                  lambda name: (directory / name).read_text())
    if overlay['resources'] != [FLUX_EXPORT]:
        raise CheckError(f'{what}: expected resources [{FLUX_EXPORT}], which apply_flux exports, found '
                         + json.dumps(overlay['resources'], default=str)[:120])
    # Any image under fluxcd/, or an installed controller's from another registry.
    names = '|'.join(map(re.escape, flux_controllers(root))).encode()
    image = re.compile(_image_reference(rb'fluxcd/[\w.-]+|' + names), re.M)
    for path in _files(root, HELM_CONFIG_DIRECTORIES):
        if path.is_file() and not path.is_symlink():
            found = image.search(path.read_bytes())
            if found:
                raise CheckError(f'{path.relative_to(root).as_posix()} has {found[0].decode(errors="replace")}; '
                                 'this check reads Flux\'s images only from the release that FLUX_VERSION installs')


def bundled_pins(upstream, k3s, traefik_pinned):
    """The components that a K3s release brings, at the K3s pin's line.

    Each must be listed once with a version, so that a renamed image or an
    unreadable tag stops the check instead of leaving a component unchecked.
    Traefik is not needed when runtime/config/traefik.yaml pins it.
    """
    tags = {}
    for image, tag in BUNDLED_IMAGE.findall(upstream.file('k3s-io/k3s', k3s.version, K3S_IMAGES)):
        tags.setdefault(image, {})[tag] = None
    pins = []
    for image, component in BUNDLED.items():
        if traefik_pinned and component.name == TRAEFIK.name:
            continue
        found = list(tags.get(image, ()))
        if len(found) != 1 or not parse_version(found[0]):
            raise CheckError(f'K3s {k3s.version}: expected one {component.name} image (rancher/{image}) with a version '
                             f'in {K3S_IMAGES}, found ' + (', '.join(found) or 'none'))
        pins.append(Pin(component, found[0], k3s.path, k3s.line, f'bundled with K3s {k3s.version}'))
    return pins


def controller_pins(upstream, flux, controllers):
    """The Flux controllers that `flux install --version` deploys.

    Flux builds each controller from manifests/bases/<name> in its release:
    the controller's Deployment, taken from the controller's own release, is
    what runs. Its CRDs come from a release as well, which does not count. The
    controller's module path is the one its go.mod declares at that release.
    """
    pins = []
    for name in controllers:
        directory = f'manifests/bases/{name}'
        what = f'Flux {flux.version} {directory}/kustomization.yaml'
        base = check_kustomization(
            upstream.file('fluxcd/flux2', flux.version, f'{directory}/kustomization.yaml'), what,
            lambda file, directory=directory: upstream.file('fluxcd/flux2', flux.version, f'{directory}/{file}'))
        deployment = re.compile(rf'https://github\.com/fluxcd/{re.escape(name)}/releases/download/'
                                rf'([^/]+)/{re.escape(name)}\.deployment\.yaml')
        versions = [found[1] for found in (deployment.fullmatch(resource) for resource in base['resources']
                                           if isinstance(resource, str)) if found]
        if len(versions) != 1 or not parse_version(versions[0]):
            raise CheckError(f'Flux {flux.version} does not deploy one {name} release with a version, found '
                             + (', '.join(versions) or 'none'))
        version = versions[0]
        modules = GO_MODULE.findall(upstream.file('fluxcd/' + name, version, 'go.mod'))
        if len(modules) != 1:
            raise CheckError(f'fluxcd/{name} {version} go.mod: expected one module path, found '
                             + (', '.join(modules) or 'none'))
        # Advisories may file a range under another major version's path, as
        # for Traefik, so the component has the path without /vN.
        component = Component(name, 'fluxcd/' + name, (re.sub(r'/v\d+$', '', modules[0]),), major_suffix=True)
        pin = Pin(component, version, flux.path, flux.line, f'deployed by Flux {flux.version}')
        if pin.modules != (modules[0],):
            raise CheckError(f'fluxcd/{name} {version} go.mod declares module {modules[0]}, '
                             f'which is not the path of a v{parse_version(version).numbers[0]} release')
        pins.append(pin)
    return pins


def verify_digests(upstream, pins):
    """A digest, not the tag beside it, decides which image runs; the tag only
    names the release that is checked. So the digest must be the tag's image."""
    for pin in pins:
        if pin.digest and pin.digest not in upstream.digests(pin.image, pin.tag):
            registry = pin.image.partition('/')[0] if pin.image.partition('/')[0] in REGISTRIES else 'Docker Hub'
            raise CheckError(f'{pin.path}:{pin.line}: {pin.digest} is not {pin.image}:{pin.tag} on {registry}, '
                             f'so it is not known to run {pin.label}')


def _score(data):
    """The CVSS score, or None to use the severity's."""
    severities = data.get('cvss_severities')
    severities = severities if isinstance(severities, dict) else {}
    for entry in (severities.get('cvss_v4'), severities.get('cvss_v3'), data.get('cvss')):
        score = entry.get('score') if isinstance(entry, dict) else None
        if isinstance(score, (int, float)) and not isinstance(score, bool) and score:
            return float(score)
    return None


def _text(value, what):
    if value is None or isinstance(value, str):
        return value or ''
    raise CheckError(f'{what}: expected text, found {json.dumps(value, default=str)[:200]}')


def _advisory(data, repository='', module=''):
    """An advisory from repository's own list, or from the reviewed database
    when it was asked for advisories that affect module."""
    ghsa = _text(data.get('ghsa_id'), 'an advisory\'s ghsa_id')
    if not ghsa:
        raise CheckError('an advisory has no ghsa_id')
    entries = data.get('vulnerabilities')
    if entries is None or entries == []:
        # It names no package or range: in a repository's own advisory an entry
        # of the repository's, in the database one of the module asked about.
        # Its range cannot be read, so it is reported unless other entries decide.
        entries = [{}]
    if not isinstance(entries, list) or not all(isinstance(entry, dict) and isinstance(entry.get('package') or {}, dict)
                                                for entry in entries):
        raise CheckError(f'{ghsa}: unexpected vulnerabilities: {json.dumps(entries, default=str)[:200]}')
    ranges = [Range(_text((entry.get('package') or {}).get('name'), ghsa) or module,
                    _text(entry.get('vulnerable_version_range'), ghsa),
                    _text(entry.get('first_patched_version') or entry.get('patched_versions'), ghsa), repository)
              for entry in entries]
    return Advisory(ghsa, (_text(data.get('severity'), ghsa) or 'unknown').lower(), _text(data.get('summary'), ghsa),
                    _text(data.get('html_url'), ghsa), _score(data), ranges)


def _merge(found, advisory):
    """Add an advisory, keeping the entries of one already found under its GHSA ID.

    A repository's own advisory comes first, and sometimes is the only one. The
    reviewed database later describes the same advisory in its Go module's
    versions, and its severity and score are reviewed, so they are kept. Both
    sets of entries are kept: evaluate weighs them.
    """
    known = found.get(advisory.ghsa)
    if known:
        advisory.ranges = known.ranges + [entry for entry in advisory.ranges if entry not in known.ranges]
    found[advisory.ghsa] = advisory


def advisories(upstream, pins):
    """Advisories by GHSA ID, with the entries from both sources."""
    found = {}
    for repository in sorted({pin.component.upstream for pin in pins}):
        url = f'/repos/{repository}/security-advisories?' + urlencode({'state': 'published', 'per_page': 100})
        for data in _records(upstream.json(url), url):
            if not data.get('withdrawn_at'):
                _merge(found, _advisory(data, repository))
    modules = set()
    for pin in pins:
        modules.update(pin.modules)
        if pin.component.major_suffix:
            # Reviewers sometimes file a later major's range under an earlier
            # major's module path; _applies keeps only the entries on the pin's.
            major = parse_version(pin.version).numbers[0]
            modules.update(module + (f'/v{number}' if number >= 2 else '')
                           for module in pin.component.modules for number in range(1, major))
    # One module at a time, so that an advisory that names no package is known
    # to be the module's.
    for module in sorted(module for module in modules if '/' in module):
        url = '/advisories?' + urlencode({'type': 'reviewed', 'ecosystem': 'go', 'affects': module, 'per_page': 100})
        for data in _records(upstream.json(url), url):
            if not data.get('withdrawn_at'):
                _merge(found, _advisory(data, module=module))
    return found


def _package(name):
    """A package name in lower case, without URL scheme, trailing slash, .git,
    Docker Hub's host, or an image reference's tag and digest."""
    name = re.sub(r'^[a-z][a-z0-9+.-]*://', '', name.strip().lower())
    name = re.sub(r'^(?:index\.|registry-1\.)?docker\.io/', '', name)
    # A Go module path has no colon, so one in the last segment starts a tag.
    name = re.sub(r'(?::[\w][\w.-]*)?(?:@sha256:[0-9a-f]+)?$', '', name)
    return name.strip('/').removesuffix('.git')


def _within(package, module):
    """Whether package is module or one of its packages, not another major version of it."""
    if package == module:
        return True
    return package.startswith(module + '/') and not re.match(r'v\d+(?:/|$)', package[len(module) + 1:])


def _applies(entry, pin):
    package = _package(entry.package)
    if package in STANDARD_LIBRARY or package.startswith('golang.org/toolchain'):
        return False
    if any(_within(package, module.lower()) for module in pin.modules):
        return True
    family = [module.lower() for module in pin.component.modules]
    if pin.component.major_suffix and any(package == module or package.startswith(module + '/') for module in family):
        # Another major version's module path: github.com/traefik/traefik alone
        # is Traefik v1. Reviewers sometimes file a later major's range under
        # it, so the entry counts when a version it names is on the pin's major
        # version, whatever operators or words come with it. One that names no
        # version it can read counts too, and in_range reports it unreadable.
        major = parse_version(pin.version).numbers[0]
        bounds = [bound for bound in map(parse_version, BARE_VERSION.findall(entry.vulnerable)) if bound]
        return not bounds or any(bound.numbers[0] == major for bound in bounds)
    if entry.repository != pin.component.upstream:
        return False
    # In the repository's own advisory, an entry that names no package, a name
    # without a host (such as "CoreDNS" or a Docker Hub image), or the
    # repository on any host (such as an image on ghcr.io) is this component's.
    # Another path on a host is another project's: fluxcd/flux2 lists its
    # controllers' modules, and github.com/acme/coredns is not CoreDNS.
    upstream = pin.component.upstream.lower()
    if package == upstream or package.endswith('/' + upstream):
        return True
    return not re.match(r'[a-z0-9-]+(?:\.[a-z0-9-]+)+/', package)


def _without_revision(version, text):
    """Whether an upper bound in text is version without the +k3sN revision
    that version has. A lower bound such as ">= 1.37.3" covers every revision."""
    if version.k3s is None:
        return False
    bounds = [parse_version(bound) for operator, bound in CONSTRAINT.findall(_ascii(text)) if operator in ('<', '<=')]
    return any(bound and bound.k3s is None and compare(version, bound) == 0 for bound in bounds)


def _line(version):
    """The release line, major.minor, that version is on."""
    return tuple(version.numbers[:2])


def _lines(text):
    """The release lines of the versions that text names."""
    return {_line(bound) for bound in map(parse_version, BARE_VERSION.findall(text)) if bound}


def _upper_bounds(text):
    """Whether text holds upper bounds alone, such as "< v1.28.1+k3s1"."""
    operators = {operator for operator, _ in CONSTRAINT.findall(_ascii(text))}
    return bool(operators) and operators <= {'<', '<='}


def _names_line(version, entries):
    """Whether a readable entry names the release line of version."""
    return any(_line(version) in _lines(entry.vulnerable) and in_range(version, entry.vulnerable) is not None
               for entry in entries)


def _on_line(version, entries):
    """The entries of a component with fixes_per_line that count for version.
    Read together, "< v1.28.1+k3s1" would cover 1.27's fix "< v1.27.5+k3s1". So
    where a readable entry names the pin's release line, a readable range of
    upper bounds alone on other lines does not count."""
    if not _names_line(version, entries):
        return entries
    return [entry for entry in entries if _line(version) in _lines(entry.vulnerable)
            or not _upper_bounds(entry.vulnerable) or in_range(version, entry.vulnerable) is None]


def _verdict(version, entries):
    """Whether entries cover version: True with the entries that do, False, or
    None with the entries that cannot be read."""
    covered = {entry: in_range(version, entry.vulnerable) for entry in entries}
    matched = [entry for entry in entries if covered[entry]]
    if matched:
        return True, matched
    unreadable = [entry for entry in entries if covered[entry] is None]
    return (None, unreadable) if unreadable else (False, [])


def evaluate(pins, found):
    """The advisories whose entries for a pin cover its version or cannot be read.

    The reviewed database decides when its entries for the pin can be read: a
    repository's own range is sometimes wrong, such as CoreDNS's ">=1.2.0" for
    an issue fixed in 1.12.4. Otherwise the repository's entries decide: the
    database has none yet, or writes a component released by date, such as
    cloudflared, in commit pseudo-versions that cannot be ordered against it.

    Where the database names the pinned K3s version without its +k3sN
    revision, which Go versions cannot hold, it cannot say whether the pin has
    the fix: "< 1.37.3" does not say whether v1.37.3+k3s1 has it if K3s's own
    range is "< v1.37.3+k3s2". The database's other entries still count if
    they cover the pin. Otherwise K3s's own entries decide if a readable one
    names the pin's release line, and failing that the advisory is reported
    to be checked by hand.
    """
    findings = []
    for pin in pins:
        version = parse_version(pin.version)
        for advisory in found.values():
            entries = [entry for entry in advisory.ranges if _applies(entry, pin)]
            database = [entry for entry in entries if not entry.repository]
            repository = [entry for entry in entries if entry.repository]
            if pin.component.fixes_per_line:
                repository = _on_line(version, repository)
            reviewed, own = _verdict(version, database), _verdict(version, repository)
            vague = [entry for entry in database if _without_revision(version, entry.vulnerable)]
            sure = _verdict(version, [entry for entry in database if entry not in vague])
            if vague and sure[0] is not True:
                if _names_line(version, repository) and own[0] is not None:
                    covered, ranges = own
                else:
                    covered, ranges = None, list(dict.fromkeys(vague + reviewed[1] + own[1]))
            elif database and reviewed[0] is not None:
                covered, ranges = reviewed
            elif repository and own[0] is not None:
                covered, ranges = own
            else:
                covered, ranges = None, reviewed[1] + own[1]
            if covered is False or not ranges:
                continue
            finding = Finding(pin, advisory, ranges, readable=covered is True)
            finding.ignored = IGNORED.get((advisory.ghsa, pin.component.name, pin.version), '')
            findings.append(finding)
    return findings


def _releases(upstream, repository):
    releases = []
    url = f'/repos/{repository}/releases?per_page=100'
    for release in _records(upstream.json(url), url):
        tag = _text(release.get('tag_name'), f'{repository} release')
        # A release without a tag could be the newest one.
        if not tag:
            raise CheckError(f'{url}: a release has no tag_name')
        version = parse_version(tag)
        if version and not version.pre and not release.get('draft') and not release.get('prerelease'):
            releases.append((version, tag, _text(release.get('published_at'), f'{repository} {tag}')[:10]))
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
            if channels is None:
                data = upstream.json(K3S_CHANNELS)
                channels = {_text(channel.get('name'), K3S_CHANNELS): _text(channel.get('latest'), K3S_CHANNELS)
                            for channel in
                            _records(data.get('data') if isinstance(data, dict) else data, K3S_CHANNELS)}
            for name in ('v%d.%d' % line, 'stable'):
                if not parse_version(channels.get(name) or ''):
                    raise CheckError(f'{K3S_CHANNELS} has no {name} release channel with a version')
            tags = {channels.get('v%d.%d' % line), channels.get('stable')}
            candidates = [(parse_version(tag), tag, '') for tag in tags if tag and parse_version(tag)]
        else:
            if component.upstream not in releases:
                releases[component.upstream] = _releases(upstream, component.upstream)
                if not releases[component.upstream]:
                    raise CheckError(f'{component.upstream} lists no release with a version')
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
    verify_digests(upstream, pins)
    by_name = {}
    for pin in pins:
        by_name.setdefault(pin.component.name, pin)
    traefik_pinned = TRAEFIK.name in by_name
    # The bootstrap's K3s, which new machines install, brings the bundled components.
    pins += bundled_pins(upstream, by_name['K3s'], traefik_pinned)
    check_flux_overlay(root)
    pins += controller_pins(upstream, by_name['Flux'], flux_controllers(root))
    result = Result(pins)
    result.findings = evaluate(pins, advisories(upstream, pins))
    try:
        result.updates = updates(upstream, pins)
    except FAILURES as error:
        result.updates_error = str(error)
    return result


# Reports --------------------------------------------------------------------

LEVEL = {'critical': 'error', 'high': 'error', 'medium': 'warning', 'moderate': 'warning', 'low': 'note'}
SEVERITY_SCORE = {'critical': 9.5, 'high': 8.0, 'medium': 5.5, 'moderate': 5.5, 'low': 2.0}
ORDER = tuple(SEVERITY_SCORE)


def _where(pin):
    return f'`{pin.path}:{pin.line}`' + (f' ({pin.via})' if pin.via else '')


def _ranges(entries):
    return '; '.join(f'`{entry.vulnerable}`' for entry in entries)


def markdown(result):
    lines = ['## Upstream components', '',
             '| Component | Pinned | Where | Advisories | Newer release |', '|---|---|---|---|---|']
    for pin in result.pins:
        severities = [f.advisory.severity for f in result.findings if f.pin is pin and f.readable and not f.ignored]
        covered = 'none'
        if severities:
            order = sorted(set(severities), key=lambda s: ORDER.index(s) if s in ORDER else len(ORDER))
            covered = f'{len(severities)} (' + ', '.join(f'{severities.count(s)} {s}' for s in order) + ')'
        newer = [f'`{u.version}`' + (' (review)' if u.review else '') for u in result.updates
                 if u.component is pin.component and u.current == pin.version]
        unknown = 'unknown' if result.updates_error else 'none'
        lines.append(f'| {pin.component.name} | `{pin.version}` | {_where(pin)} | {covered} '
                     f'| {", ".join(newer) or ("-" if pin.via else unknown)} |')
    covered = [f for f in result.findings if f.readable and not f.ignored]
    if covered:
        lines += ['', '### Advisories that cover a pinned version', '']
        lines += [f'- **{f.pin.label}**: [{f.advisory.ghsa}]({f.advisory.url}) ({f.advisory.severity}) '
                  f'{f.advisory.summary}. Range {_ranges(f.ranges)}; fixed in {f.advisory.fixed_in(f.ranges)}.'
                  for f in covered]
    unreadable = [f for f in result.findings if not f.readable and not f.ignored]
    if unreadable:
        lines += ['', '### Advisories whose range could not be read', '',
                  'Check these by hand; the version range does not parse. If one does not apply, '
                  'add it to `IGNORED` in `tools/upstream-check.py`.', '']
        lines += [f'- **{f.pin.label}**: [{f.advisory.ghsa}]({f.advisory.url}) range {_ranges(f.ranges)}'
                  for f in unreadable]
    ignored = [f for f in result.findings if f.ignored]
    if ignored:
        lines += ['', '### Advisories checked by hand and ignored', '']
        lines += [f'- **{f.pin.label}**: [{f.advisory.ghsa}]({f.advisory.url}): {f.ignored}' for f in ignored]
    notes = sorted({f'{pin.component.name}: {pin.component.note}' for pin in result.pins if pin.component.note})
    if result.updates_error:
        notes.append(f'Newer releases could not be read: {result.updates_error}')
    if notes:
        lines += ['', *[f'> {note}' for note in notes]]
    return '\n'.join(lines) + '\n'


def updates_markdown(result):
    if not result.updates:
        return ''
    lines = ['Newer upstream releases exist for components that Control Center pins outside Dependabot '
             '(`tools/upstream-check.py`). A patch stays on the pinned minor line; **review** marks a new minor '
             'or major line that needs a compatibility check first; a date-versioned **release** has no minor line.',
             '',
             '| Component | Pinned | Newer | Published | Kind | Change together |', '|---|---|---|---|---|---|']
    for update in result.updates:
        kind = 'review' if update.review else ('release' if update.component.calendar else 'patch')
        files = ', '.join(f'`{path}`' for path in update.paths)
        lines.append(f'| {update.component.name} | `{update.current}` | `{update.version}` | '
                     f'{update.published or "-"} | {kind} | {files} |')
    return '\n'.join(lines) + '\n'


def sarif(result):
    """One rule per advisory and component. Code scanning tells results apart
    by rule and line, and the Flux controllers, or the components that K3s
    bundles, share their pin's line; one advisory can cover several of them."""
    rules, results = {}, []
    for finding in result.findings:
        if finding.ignored:
            continue
        advisory, pin = finding.advisory, finding.pin
        level = LEVEL.get(advisory.severity, 'warning') if finding.readable else 'warning'
        score = advisory.score or SEVERITY_SCORE.get(advisory.severity, 5.5)
        rule = advisory.ghsa + '/' + re.sub(r'[^a-z0-9]+', '-', pin.component.name.lower()).strip('-')
        rules.setdefault(rule, {
            'id': rule,
            'shortDescription': {'text': f'{pin.component.name}: {advisory.summary or advisory.ghsa}'},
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
        results.append({'ruleId': rule, 'level': level, 'message': {'text': text},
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
        result = check(Upstream(default_token()), ROOT)
    except FAILURES as error:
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
    # Without the releases, no file: an empty one would say there are no updates.
    if args.updates and not result.updates_error:
        args.updates.write_text(updates_markdown(result))
    for finding in result.findings:
        state = 'covered by' if finding.readable else 'unreadable range in'
        state = f'ignored ({finding.ignored}):' if finding.ignored else state
        print(f'{finding.pin.label}: {state} {finding.advisory.ghsa}', file=sys.stderr)
    if result.updates_error:
        print(f'upstream check failed: newer releases could not be read: {result.updates_error}', file=sys.stderr)
        return 2
    return 1 if any(not finding.ignored for finding in result.findings) else 0


if __name__ == '__main__':
    sys.exit(main())
