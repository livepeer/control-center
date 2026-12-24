package gpumetrics

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, name, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestCopySelf(t *testing.T) {
	out := t.TempDir()
	for range 2 {
		if err := CopySelf(out); err != nil {
			t.Fatal(err)
		}
	}
	// The copy runs, as this test's own program does.
	list, err := exec.Command(filepath.Join(out, "livepeer-runtime"), "-test.list", "^TestCopySelf$").Output()
	if err != nil || string(list) != "TestCopySelf\n" {
		t.Fatal(string(list), err)
	}
}

const pluginSpec = `{"cdiVersion":"0.5.0","kind":"k8s.device-plugin.nvidia.com/gpu","devices":[{"name":"GPU-1","containerEdits":{"deviceNodes":[{"path":"/dev/nvidia0"}]}}],
"containerEdits":{"mounts":[{"hostPath":%q,"containerPath":"/usr/bin/nvidia-smi"},{"hostPath":%q,"containerPath":"/usr/lib/x86_64-linux-gnu/libnvidia-ml.so.580.196.07"},
{"hostPath":"/usr/lib/libcuda.so.580.196.07","containerPath":"/usr/lib/libcuda.so.580.196.07"}]}}`

func TestCopyDriverFiles(t *testing.T) {
	const smi, library = "/usr/bin/nvidia-smi", "/usr/lib/x86_64-linux-gnu/libnvidia-ml.so.580.196.07"
	for name, tc := range map[string]struct {
		prepare func(t *testing.T, host, cdi string)
		err     string
	}{
		"Ubuntu": {func(t *testing.T, host, cdi string) {
			write(t, host+smi, "smi")
			write(t, host+library, "nvml")
			write(t, cdi+"/gpu.json", fmt.Sprintf(pluginSpec, smi, library))
			// Another tool's spec names files of its own.
			write(t, cdi+"/other.json", strings.Replace(fmt.Sprintf(pluginSpec, "/other", "/other"), cdiKind, "example.com/gpu", 1))
			write(t, cdi+"/broken.json", "{")
			// Unreadable for any user, also root.
			if err := os.Mkdir(cdi+"/a.json", 0o755); err != nil {
				t.Fatal(err)
			}
		}, ""},
		"only an unreadable spec": {func(t *testing.T, host, cdi string) {
			if err := os.Mkdir(cdi+"/a.json", 0o755); err != nil {
				t.Fatal(err)
			}
		}, "a.json: is a directory"},
		"links through /etc/alternatives": {func(t *testing.T, host, cdi string) {
			write(t, host+"/usr/lib/nvidia/current/nvidia-smi", "smi")
			write(t, host+library, "nvml")
			for link, target := range map[string]string{smi: "/etc/alternatives/nvidia-smi", "/etc/alternatives/nvidia-smi": "../../usr/lib/nvidia/current/nvidia-smi"} {
				if err := os.MkdirAll(filepath.Dir(host+link), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, host+link); err != nil {
					t.Fatal(err)
				}
			}
			write(t, cdi+"/gpu.json", fmt.Sprintf(pluginSpec, smi, library))
		}, ""},
		"no spec yet": {func(t *testing.T, host, cdi string) {}, "the NVIDIA device plugin has not listed the driver's libnvidia-ml.so.1 yet"},
		"file is gone": {func(t *testing.T, host, cdi string) {
			write(t, host+smi, "smi")
			write(t, cdi+"/gpu.json", fmt.Sprintf(pluginSpec, smi, library))
		}, "copy the driver's libnvidia-ml.so.1"},
		"not a file": {func(t *testing.T, host, cdi string) {
			write(t, host+library+"/x", "")
			write(t, cdi+"/gpu.json", fmt.Sprintf(pluginSpec, smi, library))
		}, "not a driver file"},
		"link loop": {func(t *testing.T, host, cdi string) {
			write(t, host+"/usr/lib/x86_64-linux-gnu/x", "")
			if err := os.Symlink(library, host+library); err != nil {
				t.Fatal(err)
			}
			write(t, cdi+"/gpu.json", fmt.Sprintf(pluginSpec, smi, library))
		}, "too many links"},
	} {
		t.Run(name, func(t *testing.T) {
			host, cdi, out := t.TempDir(), t.TempDir(), t.TempDir()
			tc.prepare(t, host, cdi)
			// Twice, as when the container restarts.
			for range 2 {
				err := CopyDriverFiles(cdi, host, out)
				if tc.err != "" {
					if err == nil || !strings.Contains(err.Error(), tc.err) {
						t.Fatalf("got %v, want %s", err, tc.err)
					}
					continue
				}
				if err != nil {
					t.Fatal(err)
				}
				for file, want := range map[string]string{"nvidia-smi": "smi", "libnvidia-ml.so.1": "nvml"} {
					data, err := os.ReadFile(filepath.Join(out, file))
					info, statErr := os.Lstat(filepath.Join(out, file))
					if err != nil || statErr != nil || string(data) != want || info.Mode() != 0o555 {
						t.Fatal(file, string(data), info, err, statErr)
					}
				}
			}
		})
	}
}
