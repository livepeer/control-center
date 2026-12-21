package contract

import (
	"fmt"
	"strings"
	"testing"
)

func TestGPUsValid(t *testing.T) {
	h100 := GPUDevice{PCIAddress: "0000:41:00.0", DeviceID: "2330", KernelDriver: "nvidia", Model: "NVIDIA H100 80GB HBM3", UUID: "GPU-0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"}
	full := make([]GPUDevice, MaxGPUDevices)
	for i := range full {
		full[i] = GPUDevice{PCIAddress: fmt.Sprintf("0000:%02x:00.0", i+1), DeviceID: "2330"}
	}
	for _, test := range []struct {
		name  string
		gpus  GPUs
		valid bool
	}{
		{"none", GPUs{Devices: []GPUDevice{}}, true},
		{"none as null", GPUs{}, true},
		{"failed", GPUs{Error: "pci_unavailable"}, true},
		{"loaded", GPUs{DriverVersion: "620.73.04", Devices: []GPUDevice{h100}}, true},
		{"without driver", GPUs{Devices: []GPUDevice{{PCIAddress: "10000:e1:00.0", DeviceID: "2684", KernelDriver: "vfio-pci"}}}, true},
		{"bounded", GPUs{Devices: full, Omitted: 4}, true},
		{"failed with devices", GPUs{Error: "pci_unavailable", Devices: []GPUDevice{h100}}, false},
		{"failed with driver", GPUs{Error: "pci_unavailable", DriverVersion: "620.73.04"}, false},
		{"bad error", GPUs{Error: "PCI unavailable"}, false},
		{"omitted below bound", GPUs{Devices: []GPUDevice{h100}, Omitted: 1}, false},
		{"negative omitted", GPUs{Omitted: -1}, false},
		{"too many", GPUs{Devices: append(full, h100)}, false},
		{"duplicate", GPUs{Devices: []GPUDevice{h100, h100}}, false},
		{"bad address", GPUs{Devices: []GPUDevice{{PCIAddress: "41:00.0", DeviceID: "2330"}}}, false},
		{"bad device", GPUs{Devices: []GPUDevice{{PCIAddress: "0000:41:00.0", DeviceID: "0x2330"}}}, false},
		{"bad kernel driver", GPUs{Devices: []GPUDevice{{PCIAddress: "0000:41:00.0", DeviceID: "2330", KernelDriver: "../nvidia"}}}, false},
		{"bad model", GPUs{Devices: []GPUDevice{{PCIAddress: "0000:41:00.0", DeviceID: "2330", Model: "H100\x00"}}}, false},
		{"long model", GPUs{Devices: []GPUDevice{{PCIAddress: "0000:41:00.0", DeviceID: "2330", Model: strings.Repeat("H", 97)}}}, false},
		{"bad UUID", GPUs{Devices: []GPUDevice{{PCIAddress: "0000:41:00.0", DeviceID: "2330", UUID: "GPU-????????-????-????-????-????????????"}}}, false},
		{"bad driver version", GPUs{DriverVersion: "latest", Devices: []GPUDevice{h100}}, false},
	} {
		if got := test.gpus.Valid(); got != test.valid {
			t.Errorf("%s: Valid() = %v", test.name, got)
		}
	}
}
