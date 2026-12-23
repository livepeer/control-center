"""docs/gpu-check/app.toml, run against a stand-in for NVIDIA's CUDA library."""
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import tomllib
import unittest
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

APP = Path(__file__).resolve().parents[2] / 'docs/gpu-check/app.toml'
# The calls the app makes, on ordinary memory. CORRUPT makes reads differ from
# what was written, and FAIL_ALLOC makes the GPU run out of memory.
CUDA = r'''
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
int cuInit(unsigned flags) { return getenv("NO_DEVICE") ? 100 : 0; }
int cuGetErrorName(int code, const char **out) { *out = code == 2 ? "CUDA_ERROR_OUT_OF_MEMORY" : "CUDA_ERROR_NO_DEVICE"; return 0; }
int cuDeviceGetCount(int *n) { *n = 1; return 0; }
int cuDeviceGet(int *dev, int i) { *dev = i; return 0; }
int cuDeviceGetName(char *name, int size, int dev) { strncpy(name, "NVIDIA L4", size); return 0; }
int cuDeviceGetUuid_v2(unsigned char *uuid, int dev) { for (int i = 0; i < 16; i++) uuid[i] = i; return 0; }
int cuDeviceTotalMem_v2(size_t *n, int dev) { *n = (size_t)22 << 30; return 0; }
int cuCtxCreate_v2(void **ctx, unsigned flags, int dev) { *ctx = ctx; return 0; }
int cuCtxSetCurrent(void *ctx) { return 0; }
int cuMemAlloc_v2(unsigned long long *p, size_t n) { if (getenv("FAIL_ALLOC")) return 2; *p = (unsigned long long)malloc(n); return 0; }
int cuMemFree_v2(unsigned long long p) { free((void *)p); return 0; }
int cuMemsetD8_v2(unsigned long long p, unsigned char v, size_t n) { if (getenv("HANG")) sleep(60); memset((void *)p, v, n); return 0; }
int cuMemcpyDtoH_v2(void *out, unsigned long long p, size_t n) { memcpy(out, (void *)p, n); if (getenv("CORRUPT")) ((char *)out)[n - 1] = 0; return 0; }
'''


class GPUCheckApp(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        app = tomllib.loads(APP.read_text())
        cls.command, cls.code = app['container']['entrypoint'][:-1], app['container']['entrypoint'][-1]
        cls.port = app['http']['port']
        compiler = shutil.which('cc') or shutil.which('gcc')
        if not compiler:
            raise unittest.SkipTest('no C compiler')
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        cls.library = Path(directory.name)
        source = cls.library / 'cuda.c'
        source.write_text(CUDA)
        subprocess.run([compiler, '-shared', '-fPIC', '-o', str(cls.library / 'libcuda.so.1'), str(source)], check=True)

    def start(self, library=None, limit=30, **env):
        with socket.socket() as s:
            s.bind(('127.0.0.1', 0))
            port = s.getsockname()[1]
        listen = 'ThreadingHTTPServer(("", %d)' % self.port
        self.assertEqual(self.code.count(listen), 1)
        code = self.code.replace(listen, 'ThreadingHTTPServer(("127.0.0.1", %d)' % port)
        self.assertEqual(code.count('LIMIT = 30 '), 1)
        code = code.replace('LIMIT = 30 ', 'LIMIT = %d ' % limit)
        env = {'PATH': os.environ['PATH'], 'LD_LIBRARY_PATH': str(library or self.library), **env}
        self.assertEqual(self.command, ['python3', '-u', '-c'])
        process = subprocess.Popen([sys.executable, *self.command[1:], code], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.addCleanup(process.communicate)
        self.addCleanup(process.kill)
        return process, 'http://127.0.0.1:%d' % port

    def call(self, url, method='GET', body=None):
        try:
            with urlopen(Request(url, method=method, data=body), timeout=20) as r:
                return r.status, json.load(r)
        except HTTPError as e:
            with e:
                return e.code, json.load(e)

    def wait(self, process, url):
        for _ in range(100):
            try:
                return self.call(url + '/health')
            except (URLError, ConnectionError):
                if process.poll() is not None:
                    self.fail(process.stderr.read())
                time.sleep(0.05)
        self.fail('the app did not start')

    def test_reports_the_gpu(self):
        process, url = self.start()
        self.assertEqual(self.wait(process, url), (200, {'ok': True}))
        for _ in range(2):
            status, result = self.call(url + '/run', 'POST', b'{}')
            self.assertEqual((status, result.pop('ok'), result.pop('bytes')), (200, True, 64 << 20))
            self.assertGreater(result.pop('ms'), 0)
            self.assertEqual(result, {'gpu': {'devices': 1, 'name': 'NVIDIA L4', 'memory_mib': 22528,
                                              'uuid': 'GPU-00010203-0405-0607-0809-0a0b0c0d0e0f'}})
        for length in ('-1', 'x', '1.5', '\u00b2'):
            with socket.create_connection(('127.0.0.1', int(url.rsplit(':', 1)[1])), timeout=20) as client:
                client.sendall(('POST /run HTTP/1.0\r\nContent-Length: %s\r\n\r\n' % length).encode('latin-1'))
                self.assertIn(b' 400 ', client.recv(100))
        self.assertEqual(self.call(url + '/other')[0], 404)
        self.assertEqual(self.call(url + '/other', 'POST', b'')[0], 404)

    def test_unfinished_upload_blocks_nobody(self):
        process, url = self.start()
        self.wait(process, url)
        with socket.create_connection(('127.0.0.1', int(url.rsplit(':', 1)[1]))) as slow:
            slow.sendall(b'POST /run HTTP/1.0\r\nContent-Length: 1000\r\n\r\n{')
            time.sleep(0.2)
            started = time.monotonic()
            self.assertEqual(self.call(url + '/health')[0], 200)
            self.assertEqual(self.call(url + '/run', 'POST', b'{}')[0], 200)
            self.assertLess(time.monotonic() - started, 5)

    def test_hanging_gpu_is_not_healthy(self):
        process, url = self.start(limit=1, HANG='1')
        self.wait(process, url)
        with socket.create_connection(('127.0.0.1', int(url.rsplit(':', 1)[1]))) as hangs:
            hangs.sendall(b'POST /run HTTP/1.0\r\n\r\n')
            time.sleep(0.2)
            self.assertEqual(self.call(url + '/health')[0], 200)
            self.assertEqual(self.call(url + '/run', 'POST', b''), (503, {'ok': False, 'error': 'the GPU does not finish an earlier run'}))
            self.assertEqual(self.call(url + '/health'), (503, {'ok': False}))

    def test_reports_failures(self):
        for env, message in (({'FAIL_ALLOC': '1'}, 'cuMemAlloc_v2: CUDA_ERROR_OUT_OF_MEMORY'),
                             ({'CORRUPT': '1'}, 'GPU memory does not hold what was written')):
            process, url = self.start(**env)
            self.wait(process, url)
            self.assertEqual(self.call(url + '/run', 'POST', b''), (500, {'ok': False, 'error': message}))

    def test_stops_without_a_gpu(self):
        # A file that is no library also hides one that this host may have.
        unusable = self.library / 'unusable'
        unusable.mkdir()
        (unusable / 'libcuda.so.1').write_text('not a library')
        for library, env, message in ((unusable, {}, 'this container has no GPU'), (None, {'NO_DEVICE': '1'}, 'cuInit: CUDA_ERROR_NO_DEVICE')):
            process, _ = self.start(library, **env)
            _, stderr = process.communicate(timeout=20)
            self.assertNotEqual(process.returncode, 0)
            self.assertIn(message, stderr)


if __name__ == '__main__':
    unittest.main()
