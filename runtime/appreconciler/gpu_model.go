package appreconciler

import (
	"encoding/json"
	"math"

	"github.com/livepeer/control-center/runtime/contract"
	runner "github.com/livepeer/golang-runner"
)

// gpuAnnotation is where the host records its GPU model on the node, once its
// GPU smoke test has read it (record_gpu_model in runtime/lib/gpu.sh).
const gpuAnnotation = "livepeer.io/gpu-model"

// nodeGPU reads the GPU that apps advertise in discovery: the name NVML
// reports, unchanged, which is what clients filter on, and its memory. The
// record has no ID, because discovery is public. A missing or invalid
// annotation is nil, so it never stops an app.
func nodeGPU(annotations map[string]string) *runner.GPU {
	var model struct {
		Name      string `json:"name"`
		MemoryMiB int    `json:"memory_mib"`
	}
	if json.Unmarshal([]byte(annotations[gpuAnnotation]), &model) != nil || !contract.ValidGPUModel(model.Name) {
		return nil
	}
	if model.MemoryMiB < 0 || model.MemoryMiB > math.MaxInt32 {
		model.MemoryMiB = 0
	}
	return &runner.GPU{Name: model.Name, VRAMMB: model.MemoryMiB}
}
