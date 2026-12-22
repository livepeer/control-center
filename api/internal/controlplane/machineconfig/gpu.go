package machineconfig

import (
	"bytes"
	"embed"
	"fmt"
	"io/fs"

	"github.com/livepeer/control-center/runtime/contract"
)

// GPU manifests are added only for machines that offer GPUs.
//
//go:embed gpu
var gpuTemplates embed.FS

// GPUHostFeature is the installed-software entry that bootstrap records after
// a run with GPU support on has passed its GPU check and added the GPU runtime
// handlers and the CDI hook.
const GPUHostFeature = "host-gpu"

func gpuActive(m Desired) bool { return m.GPUCapable && !m.Terminal }

// GPUCapable reports whether a runtime report names the GPU host feature.
// Without the handlers, the GPU runtime classes cannot start Pods.
func GPUCapable(software []contract.SoftwareIdentity) bool {
	return hostFeature(software, GPUHostFeature)
}

// addGPU adds the device plugin and the GPU runtime classes.
func addGPU(files map[string][]byte, m Desired) error {
	if !gpuActive(m) {
		return nil
	}
	return fs.WalkDir(gpuTemplates, "gpu", func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		data, err := gpuTemplates.ReadFile(path)
		if err != nil {
			return err
		}
		data = []byte(templateValues(m).Replace(string(data)))
		if bytes.Contains(data, []byte("@INSTALL_DIR@")) || bytes.Contains(data, []byte("@NODE_ID@")) {
			return fmt.Errorf("unresolved GPU template value")
		}
		files["system/"+path] = data
		return nil
	})
}
