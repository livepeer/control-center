// Package hardware reads host hardware facts that ordinary management Pods can
// see without extra privileges or host mounts.
package hardware

import (
	"bufio"
	"bytes"
	"cmp"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/livepeer/control-center/runtime/contract"
)

const nvidiaVendor = "0x10de"

// detailRetry is how long a GPU without a UUID first waits before its details
// are read again; each retry doubles it, up to maxDetailRetries doublings. The
// driver fills the UUID in once it has initialised the GPU.
const (
	detailRetry      = 10 * time.Minute
	maxDetailRetries = 7
)

// pciID is a vendor or device ID as sysfs prints it.
var pciID = regexp.MustCompile(`^0x([0-9a-f]{4})$`)

// GPUReader lists NVIDIA display and 3D controllers and the NVIDIA module's
// version from sysfs under Sys, with each GPU's model and UUID from the NVIDIA
// driver's files under Proc. Sys and Proc default to "/sys" and "/proc".
//
// The driver's files under Proc take driver locks, and some drivers also lock
// their API and wake a powered-down GPU to answer a GPU's information file, so
// a stuck driver blocks those reads. Read reads only sysfs attributes itself.
// It reads information files in the background, only when a GPU first appears
// or is bound to the NVIDIA driver again, when the NVIDIA driver changes, or
// while a UUID is still missing, and returns what it already has. The zero
// value is ready to use.
type GPUReader struct {
	Sys, Proc string

	mu      sync.Mutex
	version string                // module version the details belong to
	details map[string]gpuDetails // by PCI address
	seen    map[string]string     // device ID and kernel driver by PCI address in the last scan
	// A background read keeps a GPU's details only if neither the NVIDIA
	// driver nor that GPU changed while it ran. driver counts NVIDIA driver
	// changes; boards records, for each address, the last time its board left,
	// was replaced or was bound to another kernel driver.
	driver, changes uint64
	boards          map[string]uint64
	reading         bool
	wg              sync.WaitGroup // tracks the background read, for tests
}

type gpuDetails struct {
	model, uuid string
	readAt      time.Time
	reads       int
}

// due reports whether a GPU's details should be read again.
func (d gpuDetails) due(now time.Time) bool {
	return d.uuid == "" && now.Sub(d.readAt) >= detailRetry<<max(0, min(d.reads-1, maxDetailRetries))
}

// Read returns the current inventory. Model and UUID appear once a background
// read has found them, normally by the next call.
func (r *GPUReader) Read() contract.GPUs {
	sys, proc := cmp.Or(r.Sys, "/sys"), cmp.Or(r.Proc, "/proc")
	o := scan(sys)
	if o.Error != "" {
		return o
	}
	// A plain module attribute, unlike /proc/driver/nvidia/version.
	if v := readLine(filepath.Join(sys, "module", "nvidia", "version")); contract.GPUDriverVersion.MatchString(v) {
		o.DriverVersion = v
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if o.DriverVersion != r.version || r.details == nil {
		r.version, r.details = o.DriverVersion, map[string]gpuDetails{}
		r.driver++
	}
	if r.boards == nil {
		r.boards = map[string]uint64{}
	}
	present := map[string]string{}
	for _, d := range o.Devices {
		present[d.PCIAddress] = d.DeviceID + " " + d.KernelDriver
	}
	// A GPU that left, a different device in its slot, or a GPU bound to
	// another driver is read afresh.
	for address, device := range r.seen {
		if present[address] != device {
			delete(r.details, address)
			r.changes++
			r.boards[address] = r.changes
		}
	}
	r.seen = present
	due := map[string]uint64{}
	for i := range o.Devices {
		d := &o.Devices[i]
		// Only GPUs bound to the NVIDIA driver have an information file.
		if d.KernelDriver != "nvidia" {
			continue
		}
		known, ok := r.details[d.PCIAddress]
		d.Model, d.UUID = known.model, known.uuid
		if !ok || known.due(time.Now()) {
			due[d.PCIAddress] = r.boards[d.PCIAddress]
		}
	}
	if len(due) > 0 && !r.reading {
		r.reading = true
		r.wg.Add(1)
		go r.readDetails(proc, r.driver, due)
	}
	return o
}

// readDetails reads GPUs' information files. It keeps each GPU's result unless
// the driver or that GPU changed meanwhile; the next Read then asks again. A
// retry that finds no model keeps the model already known.
func (r *GPUReader) readDetails(proc string, driver uint64, due map[string]uint64) {
	defer r.wg.Done()
	found := map[string]gpuDetails{}
	for _, address := range slices.Sorted(maps.Keys(due)) {
		model, uuid := nvidiaInformation(filepath.Join(proc, "driver", "nvidia", "gpus", address, "information"))
		found[address] = gpuDetails{model: model, uuid: uuid, readAt: time.Now()}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reading = false
	if r.driver != driver {
		return
	}
	for address, d := range found {
		if r.boards[address] != due[address] {
			continue
		}
		known := r.details[address]
		d.model, d.reads = cmp.Or(d.model, known.model), known.reads+1
		r.details[address] = d
	}
}

// scan lists NVIDIA GPUs on the PCI bus. It reads only sysfs attributes the
// kernel keeps, never the device or its driver.
func scan(sys string) contract.GPUs {
	o := contract.GPUs{Devices: []contract.GPUDevice{}}
	root := filepath.Join(sys, "bus", "pci", "devices")
	entries, err := os.ReadDir(root)
	if err != nil {
		o.Error = "pci_unavailable"
		return o
	}
	var devices []contract.GPUDevice
	for _, e := range entries {
		address, dir := e.Name(), filepath.Join(root, e.Name())
		if !contract.GPUPCIAddress.MatchString(address) || readLine(filepath.Join(dir, "vendor")) != nvidiaVendor {
			continue
		}
		// Display controllers: VGA (0x0300) and 3D (0x0302). Audio, USB and
		// NVSwitch functions on NVIDIA boards are other classes.
		class, err := strconv.ParseUint(strings.TrimPrefix(readLine(filepath.Join(dir, "class")), "0x"), 16, 32)
		if err != nil || (class>>8 != 0x0300 && class>>8 != 0x0302) {
			continue
		}
		// SR-IOV virtual functions share their GPU's vendor and class.
		if _, err := os.Lstat(filepath.Join(dir, "physfn")); err == nil {
			continue
		}
		id := pciID.FindStringSubmatch(readLine(filepath.Join(dir, "device")))
		if id == nil {
			continue
		}
		d := contract.GPUDevice{PCIAddress: address, DeviceID: id[1]}
		if target, err := os.Readlink(filepath.Join(dir, "driver")); err == nil && contract.GPUKernelDriver.MatchString(filepath.Base(target)) {
			d.KernelDriver = filepath.Base(target)
		}
		devices = append(devices, d)
	}
	slices.SortFunc(devices, func(a, b contract.GPUDevice) int { return strings.Compare(a.PCIAddress, b.PCIAddress) })
	if len(devices) > contract.MaxGPUDevices {
		o.Omitted = min(len(devices)-contract.MaxGPUDevices, contract.MaxGPUOmitted)
		devices = devices[:contract.MaxGPUDevices]
	}
	o.Devices = append(o.Devices, devices...)
	return o
}

// readLine returns the first line of a small file, lowercased and trimmed.
func readLine(path string) string {
	b := readSmall(path)
	line, _, _ := bytes.Cut(b, []byte("\n"))
	return strings.ToLower(strings.TrimSpace(string(line)))
}

func readSmall(path string) []byte {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 4096))
	if err != nil {
		return nil
	}
	return b
}

// nvidiaInformation reads the model and UUID from a GPU's information file,
// which has lines such as "Model: \t\t NVIDIA H100 80GB HBM3". The kernel driver
// names the model from its own table, so it can differ from the NVML name and is
// "Unknown" for boards missing there. Older drivers print question marks for a
// UUID they have not read yet. Both placeholders are omitted.
func nvidiaInformation(path string) (model, uuid string) {
	s := bufio.NewScanner(bytes.NewReader(readSmall(path)))
	for s.Scan() {
		key, value, ok := strings.Cut(s.Text(), ":")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		switch strings.TrimSpace(key) {
		case "Model":
			if contract.ValidGPUModel(value) && value != "Unknown" {
				model = value
			}
		case "GPU UUID":
			if contract.GPUUUID.MatchString(value) {
				uuid = value
			}
		}
	}
	return model, uuid
}
