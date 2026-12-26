"""The scripts that decide whether a commit needs new machine images."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

SCRIPTS = Path(__file__).resolve().parents[2] / '.github/scripts'
COMMIT, EARLIER = 'a' * 40, 'b' * 40
DIGEST = 'c' * 64
INPUTS = 'inputs-' + DIGEST


class ImageInputs(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.env = {**os.environ, 'GIT_CONFIG_GLOBAL': '/dev/null', 'GIT_AUTHOR_NAME': 'test', 'GIT_AUTHOR_EMAIL': 'test@example.invalid',
                    'GIT_COMMITTER_NAME': 'test', 'GIT_COMMITTER_EMAIL': 'test@example.invalid'}
        self.git('init', '-q')
        for name in ('go.mod', 'go.sum', 'schema/schema.go', 'secrets/key.go', 'runtime/Dockerfile', 'runtime/Dockerfile.dockerignore',
                     'runtime/lib/gpu.sh', 'runtime/consumer/process.go', 'runtime/services/Dockerfile.node',
                     'runtime/services/Dockerfile.node.dockerignore', 'runtime/services/Dockerfile.tunnel',
                     'runtime/services/Dockerfile.tunnel.dockerignore', 'ui/main.tsx', 'api/server.go'):
            self.write(name, name)
        self.commit()

    def git(self, *args):
        subprocess.run(['git', *args], cwd=self.root, env=self.env, check=True, capture_output=True)

    def write(self, name, text):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def commit(self):
        self.git('add', '-A')
        self.git('commit', '-q', '-m', 'change')

    def inputs(self, *args):
        result = subprocess.run([SCRIPTS / 'image-inputs.sh', *args], cwd=self.root, env=self.env, text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertRegex(result.stdout, r'\A[0-9a-f]{64}\n\Z')
        return result.stdout

    def test_only_what_the_runtime_image_copies_counts(self):
        before = self.inputs('runtime')
        for name in ('ui/main.tsx', 'api/server.go', 'docs/new.md', 'runtime/README.md', 'runtime/consumer/process_test.go',
                     'runtime/tests/test_bootstrap.py', 'runtime/services/Dockerfile.node', 'schema/schema_test.go'):
            self.write(name, 'changed')
        self.commit()
        self.assertEqual(self.inputs('runtime'), before)
        seen = {before}
        for name in ('go.mod', 'go.sum', 'schema/schema.go', 'secrets/key.go', 'runtime/Dockerfile', 'runtime/Dockerfile.dockerignore',
                     'runtime/lib/gpu.sh', 'runtime/consumer/process.go', 'runtime/new/directory.go'):
            self.write(name, 'changed')
            self.commit()
            seen.add(self.inputs('runtime'))
        (self.root / 'runtime/lib/gpu.sh').chmod(0o755)
        self.commit()
        seen.add(self.inputs('runtime'))
        self.git('mv', 'runtime/consumer/process.go', 'runtime/consumer/start.go')
        self.commit()
        seen.add(self.inputs('runtime'))
        self.assertEqual(len(seen), 12)

    def test_a_raised_recipe_rebuilds_every_machine_image(self):
        script = (SCRIPTS / 'image-inputs.sh').read_text()
        self.assertEqual(len(re.findall(r'^recipe=\d+$', script, re.M)), 1)
        raised = self.root / 'image-inputs.sh'
        raised.write_text(re.sub(r'^recipe=\d+$', 'recipe=1000', script, flags=re.M))
        for args in (('runtime',), ('connector', 'runtime@1'), ('node', 'runtime@1')):
            result = subprocess.run(['bash', raised, *args], cwd=self.root, env=self.env, text=True, capture_output=True, check=True)
            self.assertNotEqual(result.stdout, self.inputs(*args))

    def test_uncommitted_changes_do_not_count(self):
        before = self.inputs('runtime')
        self.write('runtime/lib/gpu.sh', 'changed')
        self.assertEqual(self.inputs('runtime'), before)

    def test_managed_images_follow_their_dockerfile_and_values(self):
        node = self.inputs('node', 'runtime@1', 'v1.0.14')
        self.assertEqual(self.inputs('node', 'runtime@1', 'v1.0.14'), node)
        others = {self.inputs('node', 'runtime@2', 'v1.0.14'), self.inputs('node', 'runtime@1', 'v1.0.15'),
                  self.inputs('node', 'v1.0.14', 'runtime@1'), self.inputs('connector', 'runtime@1', 'v1.0.14')}
        self.assertEqual(len(others - {node}), 4)
        self.write('runtime/services/Dockerfile.tunnel', 'changed')
        self.commit()
        self.assertEqual(self.inputs('node', 'runtime@1', 'v1.0.14'), node)
        self.write('runtime/services/Dockerfile.node', 'changed')
        self.commit()
        self.assertNotEqual(self.inputs('node', 'runtime@1', 'v1.0.14'), node)

    def test_unusable_arguments_fail(self):
        for args in ((), ('api',), ('runtime', 'extra'), ('node',), ('node', ''), ('node', 'a\nb')):
            with self.subTest(args=args):
                result = subprocess.run([SCRIPTS / 'image-inputs.sh', *args], cwd=self.root, env=self.env, text=True, capture_output=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, '')

    def test_the_fingerprint_covers_what_the_dockerfiles_copy(self):
        repository = SCRIPTS.parents[1]
        script = (SCRIPTS / 'image-inputs.sh').read_text()
        listed = set(re.search(r'list=\$\(files ([^|]+) \|', script)[1].split())
        copied = set()
        for line in (repository / 'runtime/Dockerfile').read_text().splitlines():
            if re.match(r'(COPY|ADD) ', line) and '--from=' not in line:
                copied.update(word.removeprefix('./').split('/')[0] for word in line.split()[1:-1])
        self.assertEqual(copied, listed)
        # The script leaves these out, so the build must not see them either.
        ignored = (repository / 'runtime/Dockerfile.dockerignore').read_text().splitlines()[-4:]
        self.assertEqual(ignored, ['**/*_test.go', '**/*.md', 'runtime/tests', 'runtime/services'])
        # The other Dockerfiles can copy no file: only they count themselves.
        for name in ('node', 'tunnel'):
            rules = (repository / f'runtime/services/Dockerfile.{name}.dockerignore').read_text().splitlines()
            self.assertEqual([rule for rule in rules if rule and not rule.startswith('#')], ['**'])


@unittest.skipUnless(shutil.which('jq'), 'the scripts use jq')
class ImageReference(unittest.TestCase):
    """The lookups run against a stand-in for curl that serves one registry."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.tags = {}
        for name, body in (('curl', '''#!/usr/bin/env python3
import json, os, pathlib, sys
args, root = sys.argv[1:], pathlib.Path(os.environ['REGISTRY_ROOT'])
output, url = args[args.index('--output') + 1], args[-1]
if os.environ.get('BROKEN') and '/manifests/' + os.environ['BROKEN'] in url:
    status, body = 500, b'{}'
elif url.startswith('https://ghcr.io/token'):
    status, body = 200, b'{"token":"fixture"}'
else:
    _, _, _, _, _, image, kind, name = url.split('/')
    path = root / image / kind / name.replace(':', '-')
    status = 200 if path.exists() else 404
    body = path.read_bytes() if path.exists() else b'{"errors":[{"code":"MANIFEST_UNKNOWN"}]}'
pathlib.Path(output).write_bytes(body)
print(status, end='')
'''), ('docker', '''#!/usr/bin/env python3
import json, os, pathlib, sys
args, root = sys.argv[1:], pathlib.Path(os.environ['REGISTRY_ROOT'])
if args[:3] == ['buildx', 'imagetools', 'inspect']:
    image, digest = args[3].removeprefix('ghcr.io/livepeer/').split('@')
    manifest = json.loads((root / image / 'manifests' / digest.replace(':', '-')).read_bytes())
    print((root / image / 'blobs' / manifest['config']['digest'].replace(':', '-')).read_text())
    sys.exit()
assert args[:4] == ['buildx', 'imagetools', 'create', '--prefer-index=false'] and args[4] == '--tag', args
image, tag = args[5].removeprefix('ghcr.io/livepeer/').split(':')
digest = args[6].split('@')[1].replace(':', '-')
data = (root / image / 'manifests' / digest).read_bytes()
(root / image / 'manifests' / tag).write_bytes(data + (b' ' if os.environ.get('REWRITES') else b''))
''')):
            path = self.root / 'bin' / name
            path.parent.mkdir(exist_ok=True)
            path.write_text(body)
            path.chmod(0o755)
        self.env = {**os.environ, 'PATH': f'{self.root / "bin"}:{os.environ["PATH"]}', 'REGISTRY_ROOT': str(self.root / 'registry')}
        self.env.pop('GHCR_TOKEN', None)

    def publish(self, name, revision, *tags, inputs=DIGEST):
        store = self.root / 'registry' / f'controlcenter-{name}'
        config = json.dumps({'os': 'linux', 'architecture': 'amd64', 'config': {'Labels': {
            'org.opencontainers.image.revision': revision, **({'io.livepeer.image.inputs': inputs} if inputs else {})}}}).encode()
        manifest = json.dumps({'mediaType': 'application/vnd.oci.image.manifest.v1+json',
                               'config': {'digest': 'sha256:' + hashlib.sha256(config).hexdigest()}}).encode()
        digest = hashlib.sha256(manifest).hexdigest()
        for kind, key, data in (('blobs', 'sha256-' + hashlib.sha256(config).hexdigest(), config), ('manifests', 'sha256-' + digest, manifest),
                                *(('manifests', tag, manifest) for tag in tags)):
            (store / kind).mkdir(parents=True, exist_ok=True)
            (store / kind / key).write_bytes(data)
        return f'ghcr.io/livepeer/controlcenter-{name}@sha256:{digest}\n'

    def run_script(self, script, *args, **env):
        return subprocess.run([SCRIPTS / script, *args], env={**self.env, **env}, text=True, capture_output=True)

    def test_only_a_machine_image_can_come_from_an_earlier_commit(self):
        for name in ('runtime', 'connector', 'node'):
            reference = self.publish(name, EARLIER, 'sha-' + COMMIT, INPUTS)
            for tag in (COMMIT, INPUTS):
                self.assertEqual(self.run_script('image-ref.sh', name, tag).stdout, reference)
        for name in ('api', 'secrets', 'grafana'):
            self.publish(name, EARLIER, 'sha-' + COMMIT)
            result = self.run_script('image-ref.sh', name, COMMIT)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(f'is not a linux/amd64 build of {COMMIT}', result.stderr)
            self.assertNotEqual(self.run_script('image-ref.sh', name, INPUTS).returncode, 0)
        for inputs in (None, 'unknown'):
            self.publish('runtime', EARLIER, 'sha-' + COMMIT, inputs=inputs)
            self.assertNotEqual(self.run_script('image-ref.sh', 'runtime', COMMIT).returncode, 0)
        # Images from before the label come from their commit.
        reference = self.publish('runtime', COMMIT, 'sha-' + COMMIT, inputs=None)
        self.assertEqual(self.run_script('image-ref.sh', 'runtime', COMMIT).stdout, reference)
        self.publish('runtime', EARLIER, INPUTS, inputs='d' * 64)
        self.assertNotEqual(self.run_script('image-ref.sh', 'runtime', INPUTS).returncode, 0)

    def test_reuse_keeps_the_digest(self):
        missing = self.run_script('reuse-image.sh', 'runtime', COMMIT, INPUTS)
        self.assertEqual((missing.returncode, missing.stdout), (0, ''), missing.stderr)
        reference = self.publish('runtime', EARLIER, 'sha-' + EARLIER, INPUTS)
        reused = self.run_script('reuse-image.sh', 'runtime', COMMIT, INPUTS)
        self.assertEqual((reused.returncode, reused.stdout), (0, reference), reused.stderr)
        self.assertEqual(self.run_script('image-ref.sh', 'runtime', COMMIT).stdout, reference)

    def test_a_missing_inputs_tag_is_repaired(self):
        # The publish of COMMIT stopped between its two tags.
        reference = self.publish('runtime', COMMIT, 'sha-' + COMMIT)
        result = self.run_script('reuse-image.sh', 'runtime', COMMIT, INPUTS)
        self.assertEqual((result.returncode, result.stdout), (0, reference), result.stderr)
        self.assertEqual(self.run_script('image-ref.sh', 'runtime', INPUTS).stdout, reference)

    def test_an_image_without_the_label_gets_no_inputs_tag(self):
        reference = self.publish('runtime', COMMIT, 'sha-' + COMMIT, inputs=None)
        self.assertEqual(self.run_script('reuse-image.sh', 'runtime', COMMIT, INPUTS).stdout, reference)
        lookup = self.run_script('image-ref.sh', 'runtime', INPUTS)
        self.assertEqual((lookup.returncode, lookup.stdout), (0, ''), lookup.stderr)

    def test_a_registry_error_is_not_a_missing_image(self):
        self.publish('runtime', EARLIER, INPUTS)
        for broken in (INPUTS, 'sha-' + COMMIT):
            result = self.run_script('reuse-image.sh', 'runtime', COMMIT, INPUTS, BROKEN=broken)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, '')

    def test_reuse_fails_when_the_registry_holds_another_image(self):
        self.publish('runtime', EARLIER, INPUTS)
        result = self.run_script('reuse-image.sh', 'runtime', COMMIT, INPUTS, REWRITES='1')
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, '')


if __name__ == '__main__':
    unittest.main()
