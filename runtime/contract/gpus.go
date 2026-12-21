package contract

import "regexp"

// MaxGPUDevices bounds the GPUs one report lists; the rest are counted in
// Omitted, up to MaxGPUOmitted.
const (
	MaxGPUDevices = 16
	MaxGPUOmitted = 1024
)

// GPUs is the NVIDIA GPU inventory Runtime read from the host. The host
// administrator controls those sources, so it is a claim, not a measurement.
type GPUs struct {
	// Error is set when PCI devices could not be listed. Devices is then empty.
	Error string `json:"error,omitempty"`
	// DriverVersion is the loaded NVIDIA kernel driver's version.
	DriverVersion string      `json:"driver_version,omitempty"`
	Devices       []GPUDevice `json:"devices"`
	Omitted       int         `json:"omitted,omitempty"`
}

// GPUDevice is one NVIDIA display or 3D controller on the PCI bus.
type GPUDevice struct {
	PCIAddress string `json:"pci_address"`
	DeviceID   string `json:"device_id"`
	// KernelDriver is the driver bound to the device, such as nvidia,
	// nouveau or vfio-pci, and empty when none is bound.
	KernelDriver string `json:"kernel_driver,omitempty"`
	// Model and UUID come from the NVIDIA driver, so they need it loaded.
	Model string `json:"model,omitempty"`
	UUID  string `json:"uuid,omitempty"`
}

var (
	GPUPCIAddress    = regexp.MustCompile(`^[0-9a-f]{4,8}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]$`)
	GPUDeviceID      = regexp.MustCompile(`^[0-9a-f]{4}$`)
	GPUKernelDriver  = regexp.MustCompile(`^[a-z0-9_-]{1,32}$`)
	GPUDriverVersion = regexp.MustCompile(`^[0-9]{1,4}(\.[0-9]{1,4}){1,3}$`)
	GPUUUID          = regexp.MustCompile(`^GPU-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	gpuError         = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
)

// ValidGPUModel accepts 1 to 96 printable ASCII characters.
func ValidGPUModel(s string) bool {
	if s == "" || len(s) > 96 {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r > 0x7e {
			return false
		}
	}
	return true
}

// Valid reports whether g is an inventory Runtime could have produced: a
// failure without devices, or at most MaxGPUDevices distinct well-formed devices
// with any others counted in Omitted.
func (g GPUs) Valid() bool {
	if g.Error != "" {
		return gpuError.MatchString(g.Error) && len(g.Devices) == 0 && g.Omitted == 0 && g.DriverVersion == ""
	}
	if len(g.Devices) > MaxGPUDevices || g.Omitted < 0 || g.Omitted > MaxGPUOmitted || (g.Omitted > 0 && len(g.Devices) < MaxGPUDevices) ||
		(g.DriverVersion != "" && !GPUDriverVersion.MatchString(g.DriverVersion)) {
		return false
	}
	seen := map[string]bool{}
	for _, d := range g.Devices {
		if !GPUPCIAddress.MatchString(d.PCIAddress) || seen[d.PCIAddress] || !GPUDeviceID.MatchString(d.DeviceID) ||
			(d.KernelDriver != "" && !GPUKernelDriver.MatchString(d.KernelDriver)) ||
			(d.Model != "" && !ValidGPUModel(d.Model)) || (d.UUID != "" && !GPUUUID.MatchString(d.UUID)) {
			return false
		}
		seen[d.PCIAddress] = true
	}
	return true
}
