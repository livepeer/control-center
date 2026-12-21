package machineconfig

import "testing"

func TestDesiredRuntimeAcceptsGPUInventory(t *testing.T) {
	if !DesiredRuntime(Desired{}).MachineGPUs {
		t.Fatal("Runtime is not told that Control Center accepts GPU inventory")
	}
}
