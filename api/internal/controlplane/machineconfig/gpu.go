package machineconfig

import (
	"bytes"
	"embed"
	"fmt"
	"io/fs"

	"github.com/livepeer/control-center/runtime/contract"
	"github.com/livepeer/control-center/runtime/gvisor"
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
// Without the handlers, Pods of the GPU runtime classes cannot start.
func GPUCapable(software []contract.SoftwareIdentity) bool {
	return hostFeature(software, GPUHostFeature)
}

// addGPU adds the device plugin. Every machine has the GPU runtime classes.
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

// GPU status reasons, from the most basic problem up.
const (
	GPUReasonSupportOff = "gpu_support_off"
	// GPUReasonFeatureMissing is a host whose GPU record says it offers GPUs
	// but whose reported host features lack them: Runtime could not read the
	// feature record, or an older bootstrap withdrew GPUs without updating the
	// GPU record. The GPU workloads are not delivered.
	GPUReasonFeatureMissing    = "gpu_feature_missing"
	GPUReasonCheckFailed       = "gpu_check_failed"
	GPUReasonSmokeFailed       = "gpu_smoke_failed"
	GPUReasonDriverNotLoaded   = "gpu_driver_not_loaded"
	GPUReasonDriverUnsupported = "gpu_driver_unsupported"
	// GPUReasonInventoryUnreadable is a host that offers GPUs whose inventory
	// Runtime could not read; the GPU workloads stay delivered.
	GPUReasonInventoryUnreadable = "gpu_inventory_unreadable"
	// GPUReasonNoneDetected is a host that offers GPUs but lists none, such as
	// after a GPU fell off the bus.
	GPUReasonNoneDetected = "gpu_none_detected"
	// GPUReasonNoneAllocatable is none registered yet, or all marked
	// unhealthy by the device plugin.
	GPUReasonNoneAllocatable = "gpu_none_allocatable"
	// GPUReasonSomeUnallocatable leaves the others usable: the device plugin
	// registered fewer GPUs than use the NVIDIA driver, such as after it
	// marked some unhealthy.
	GPUReasonSomeUnallocatable = "gpu_some_unallocatable"
)

// GPUStatus is whether a machine's GPUs can run apps, from its latest report.
type GPUStatus struct {
	Usable bool `json:"usable"`
	// Reason says why not, or, for usable GPUs, why some cannot be allocated.
	Reason string `json:"reason,omitempty"`
	// Allocatable is how many GPUs the kubelet can allocate, when reported.
	Allocatable *int `json:"allocatable,omitempty"`
}

// GPUState returns a report's GPU status, or nil when it lists no NVIDIA GPU
// and offers none.
func GPUState(r Report) *GPUStatus {
	g := r.GPUs
	if g == nil || g.Error != "" || len(g.Devices)+g.Omitted == 0 {
		// A host's record says why GPUs are not offered, whatever the inventory.
		if support := r.GPUSupport; !GPUCapable(r.Software) && support != nil {
			switch {
			case support.State == contract.GPUSupportWithdrawn && support.Reason == contract.GPUSmokeFailed:
				return &GPUStatus{Reason: GPUReasonSmokeFailed}
			case support.State == contract.GPUSupportWithdrawn:
				return &GPUStatus{Reason: GPUReasonCheckFailed}
			case support.State == contract.GPUSupportOffered:
				return &GPUStatus{Reason: GPUReasonFeatureMissing, Allocatable: support.Allocatable}
			}
		}
		if !GPUCapable(r.Software) || g == nil {
			return nil
		}
		// The host offers GPUs, so the workloads are delivered.
		s := &GPUStatus{}
		if r.GPUSupport != nil {
			s.Allocatable = r.GPUSupport.Allocatable
		}
		switch {
		case g.Error == "":
			s.Reason = GPUReasonNoneDetected
		case s.Allocatable != nil && *s.Allocatable == 0:
			s.Reason = GPUReasonNoneAllocatable
		default:
			s.Usable, s.Reason = true, GPUReasonInventoryUnreadable
		}
		return s
	}
	bound := 0
	for _, d := range g.Devices {
		if d.KernelDriver == "nvidia" {
			bound++
		}
	}
	s := &GPUStatus{}
	support := r.GPUSupport
	if support != nil {
		s.Allocatable = support.Allocatable
	}
	// The status follows delivery: while the host feature is reported,
	// Control Center delivers the GPU workloads, and the host's record only
	// says why GPUs are not offered.
	offered := GPUCapable(r.Software)
	switch {
	case !offered && support != nil && support.State == contract.GPUSupportWithdrawn && support.Reason == contract.GPUSmokeFailed:
		s.Reason = GPUReasonSmokeFailed
	case !offered && support != nil && support.State == contract.GPUSupportWithdrawn:
		s.Reason = GPUReasonCheckFailed
	case !offered && support != nil && support.State == contract.GPUSupportOffered:
		s.Reason = GPUReasonFeatureMissing
	case !offered:
		s.Reason = GPUReasonSupportOff
	// Before the binding: an unsupported driver withholds the workloads.
	case UnsupportedGPUDriver(r):
		s.Reason = GPUReasonDriverUnsupported
	case noGPUDriver(r):
		s.Reason = GPUReasonDriverNotLoaded
	case s.Allocatable != nil && *s.Allocatable == 0:
		s.Reason = GPUReasonNoneAllocatable
	default:
		s.Usable = true
		// GPUs left out of the report have no known driver to compare.
		if s.Allocatable != nil && g.Omitted == 0 && *s.Allocatable < bound {
			s.Reason = GPUReasonSomeUnallocatable
		}
	}
	return s
}

// GPUWorkloadsWithheld reports whether a report shows a driver that gVisor
// does not support; GPU sandboxes cannot start whatever is delivered. GPUs
// with no NVIDIA driver loaded are not withheld: some hosts load the module
// only when NVML, through the device plugin, first asks for it.
func GPUWorkloadsWithheld(r Report) bool { return UnsupportedGPUDriver(r) }

// noGPUDriver reports whether no listed GPU uses the NVIDIA driver: it is not
// loaded, or they are bound to another driver such as vfio-pci.
func noGPUDriver(r Report) bool {
	g := r.GPUs
	// GPUs left out of the report may use it.
	if g == nil || g.Error != "" || len(g.Devices) == 0 || g.Omitted > 0 {
		return false
	}
	for _, d := range g.Devices {
		if d.KernelDriver == "nvidia" {
			return false
		}
	}
	return true
}

// UnsupportedGPUDriver reports whether a report shows a driver that the
// machine's gVisor, the release this Control Center installs, does not
// support. GPU sandboxes then cannot start, so the GPU workloads are withheld
// until the driver changes. A machine still on another gVisor release, which
// was not checked, is not withheld.
func UnsupportedGPUDriver(r Report) bool {
	g := r.GPUs
	if g == nil || len(g.Devices) == 0 || g.DriverVersion == "" || gvisor.SupportsNVIDIADriver(g.DriverVersion) {
		return false
	}
	return InstalledGVisor(r.Software) == gvisor.Version()
}

// InstalledGVisor returns the gVisor release a report says is installed, or
// "" when it names none.
func InstalledGVisor(software []contract.SoftwareIdentity) string {
	for _, s := range software {
		if s.Component == "gvisor" && s.Scope == "installed" {
			return s.Version
		}
	}
	return ""
}
