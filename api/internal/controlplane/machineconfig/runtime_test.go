package machineconfig

import "testing"

func TestDesiredRuntimeAcceptsGPUInventory(t *testing.T) {
	if !DesiredRuntime(Desired{}).AppGPUs {
		t.Fatal("Runtime not told that a GPU budget is accepted")
	}
	if !DesiredRuntime(Desired{}).MachineGPUSupport {
		t.Fatal("Runtime not told that GPU support is accepted")
	}
	if !DesiredRuntime(Desired{}).MachineGPUs {
		t.Fatal("Runtime is not told that Control Center accepts GPU inventory")
	}
}
