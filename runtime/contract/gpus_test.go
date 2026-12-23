package contract

import (
	"fmt"
	"strings"
	"testing"
	"time"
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

func TestGPUSupportValid(t *testing.T) {
	at := time.Date(2026, 12, 22, 11, 7, 7, 0, time.UTC)
	one, none, many := 1, 0, MaxGPUAllocatable+1
	for _, test := range []struct {
		name    string
		support GPUSupport
		valid   bool
	}{
		{"off", GPUSupport{State: GPUSupportOff}, true},
		{"offered and passed", GPUSupport{State: GPUSupportOffered, Smoke: "passed", SmokeAt: &at, Allocatable: &one}, true},
		{"offered, none allocatable", GPUSupport{State: GPUSupportOffered, Allocatable: &none}, true},
		{"check failed", GPUSupport{State: GPUSupportWithdrawn, Reason: GPUCheckFailed}, true},
		{"smoke failed", GPUSupport{State: GPUSupportWithdrawn, Reason: GPUSmokeFailed, Smoke: "failed", SmokeAt: &at}, true},
		{"unknown state", GPUSupport{State: "on"}, false},
		{"withdrawn without reason", GPUSupport{State: GPUSupportWithdrawn}, false},
		{"offered with reason", GPUSupport{State: GPUSupportOffered, Reason: GPUCheckFailed}, false},
		{"unknown reason", GPUSupport{State: GPUSupportWithdrawn, Reason: "driver_broken"}, false},
		{"smoke without time", GPUSupport{State: GPUSupportOffered, Smoke: "passed"}, false},
		{"time without smoke", GPUSupport{State: GPUSupportOffered, SmokeAt: &at}, false},
		{"unknown smoke", GPUSupport{State: GPUSupportOffered, Smoke: "ok", SmokeAt: &at}, false},
		{"zero smoke time", GPUSupport{State: GPUSupportOffered, Smoke: "passed", SmokeAt: &time.Time{}}, false},
		{"too many allocatable", GPUSupport{State: GPUSupportOffered, Allocatable: &many}, false},
		{"allocatable while off", GPUSupport{State: GPUSupportOff, Allocatable: &one}, false},
		{"allocatable while withdrawn", GPUSupport{State: GPUSupportWithdrawn, Reason: GPUCheckFailed, Allocatable: &none}, false},
	} {
		if got := test.support.Valid(); got != test.valid {
			t.Errorf("%s: Valid() = %v", test.name, got)
		}
	}
}
