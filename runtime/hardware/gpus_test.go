package hardware

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"syscall"
	"testing"
	"time"

	"github.com/livepeer/control-center/runtime/contract"
)

type pciDevice struct {
	address, vendor, class, device, driver string
}

func fakeHost(t *testing.T, devices []pciDevice, version string, information map[string]string) (string, string) {
	t.Helper()
	sys, proc := t.TempDir(), t.TempDir()
	root := filepath.Join(sys, "bus", "pci", "devices")
	for _, d := range devices {
		dir := filepath.Join(sys, "devices", "pci0000:00", d.address)
		write(t, filepath.Join(dir, "vendor"), d.vendor+"\n")
		write(t, filepath.Join(dir, "class"), d.class+"\n")
		write(t, filepath.Join(dir, "device"), d.device+"\n")
		if d.driver != "" {
			if err := os.Symlink("../../../bus/pci/drivers/"+d.driver, filepath.Join(dir, "driver")); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.MkdirAll(root, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(dir, filepath.Join(root, d.address)); err != nil {
			t.Fatal(err)
		}
	}
	if devices == nil {
		if err := os.MkdirAll(root, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if version != "" {
		write(t, filepath.Join(sys, "module", "nvidia", "version"), version)
	}
	for address, info := range information {
		write(t, filepath.Join(proc, "driver", "nvidia", "gpus", address, "information"), info)
	}
	return sys, proc
}

// settled reads, waits for the background detail read, and reads again.
func settled(t *testing.T, r *GPUReader) contract.GPUs {
	t.Helper()
	r.Read()
	wait(t, r)
	return r.Read()
}

func wait(t *testing.T, r *GPUReader) {
	t.Helper()
	done := make(chan struct{})
	go func() { r.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("background detail read did not finish")
	}
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

const (
	openVersion        = "620.73.04\n"
	proprietaryVersion = "550.54.15\n"
	h100Information    = "Model: \t\t NVIDIA H100 80GB HBM3\nIRQ:   \t\t 151\nGPU UUID: \t GPU-0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0\nVideo BIOS: \t 96.00.99.00.01\nBus Type: \t PCIe\nDMA Size: \t 52 bits\nDMA Mask: \t 0xfffffffffffff\nBus Location: \t 0000:41:00.0\nDevice Minor: \t 0\nGPU Excluded:\t No\n"
)

func TestNVIDIAGPUs(t *testing.T) {
	audio := pciDevice{"0000:41:00.1", "0x10de", "0x040300", "0x22ba", "snd_hda_intel"}
	other := pciDevice{"0000:00:02.0", "0x8086", "0x030000", "0x46a6", "i915"}
	h100 := pciDevice{"0000:41:00.0", "0x10de", "0x030200", "0x2330", "nvidia"}
	for _, test := range []struct {
		name        string
		devices     []pciDevice
		version     string
		information map[string]string
		want        contract.GPUs
	}{
		{name: "no GPUs", devices: []pciDevice{other}, want: contract.GPUs{Devices: []contract.GPUDevice{}}},
		{name: "no PCI devices", want: contract.GPUs{Devices: []contract.GPUDevice{}}},
		{
			name:    "driver not loaded",
			devices: []pciDevice{other, audio, {"0000:01:00.0", "0x10de", "0x030000", "0x2684", "nouveau"}, {"0000:02:00.0", "0x10de", "0x030000", "0x2684", ""}},
			want:    contract.GPUs{Devices: []contract.GPUDevice{{PCIAddress: "0000:01:00.0", DeviceID: "2684", KernelDriver: "nouveau"}, {PCIAddress: "0000:02:00.0", DeviceID: "2684"}}},
		},
		{
			name:        "driver loaded",
			devices:     []pciDevice{other, audio, h100},
			version:     openVersion,
			information: map[string]string{"0000:41:00.0": h100Information},
			want: contract.GPUs{DriverVersion: "620.73.04", Devices: []contract.GPUDevice{
				{PCIAddress: "0000:41:00.0", DeviceID: "2330", KernelDriver: "nvidia", Model: "NVIDIA H100 80GB HBM3", UUID: "GPU-0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"},
			}},
		},
		{
			name:        "unnamed board, uncached UUID and proprietary driver",
			devices:     []pciDevice{h100},
			version:     proprietaryVersion,
			information: map[string]string{"0000:41:00.0": "Model: \t\t Unknown\nGPU UUID: \t GPU-????????-????-????-????-????????????\n"},
			want: contract.GPUs{DriverVersion: "550.54.15", Devices: []contract.GPUDevice{
				{PCIAddress: "0000:41:00.0", DeviceID: "2330", KernelDriver: "nvidia"},
			}},
		},
		{
			name:        "malformed driver files",
			devices:     []pciDevice{h100, {"0000:42:00.0", "0x10de", "0x030200", "bogus", "nvidia"}, {"0000:43:00.0", "0x10de", "class", "0x2330", "nvidia"}},
			version:     "unknown\n",
			information: map[string]string{"0000:41:00.0": "Model: \x1b[31mspoofed\nGPU UUID: GPU-1\n"},
			want:        contract.GPUs{Devices: []contract.GPUDevice{{PCIAddress: "0000:41:00.0", DeviceID: "2330", KernelDriver: "nvidia"}}},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			sys, proc := fakeHost(t, test.devices, test.version, test.information)
			got := settled(t, &GPUReader{Sys: sys, Proc: proc})
			if !reflect.DeepEqual(got, test.want) {
				t.Fatalf("got %+v\nwant %+v", got, test.want)
			}
			if !got.Valid() {
				t.Fatalf("Control Center would reject %+v", got)
			}
		})
	}
}

func TestNVIDIAGPUsBoundsTheList(t *testing.T) {
	var devices []pciDevice
	for i := range contract.MaxGPUDevices + 3 {
		devices = append(devices, pciDevice{fmt.Sprintf("0000:%02x:00.0", 0x80-i), "0x10de", "0x030200", "0x2330", "nvidia"})
	}
	sys, proc := fakeHost(t, devices, "", nil)
	got := settled(t, &GPUReader{Sys: sys, Proc: proc})
	if len(got.Devices) != contract.MaxGPUDevices || got.Omitted != 3 || got.Devices[0].PCIAddress != "0000:6e:00.0" || !got.Valid() {
		t.Fatalf("unbounded or unsorted inventory: %d devices, %d omitted, first %s", len(got.Devices), got.Omitted, got.Devices[0].PCIAddress)
	}
}

func TestNVIDIAGPUsReportsUnreadablePCI(t *testing.T) {
	got := settled(t, &GPUReader{Sys: filepath.Join(t.TempDir(), "missing"), Proc: t.TempDir()})
	if got.Error != "pci_unavailable" || got.Devices == nil || len(got.Devices) != 0 || !got.Valid() {
		t.Fatalf("detection failure: %+v", got)
	}
}

func TestGPUReaderSkipsVirtualFunctionsAndKeepsSixteen(t *testing.T) {
	var devices []pciDevice
	for i := range contract.MaxGPUDevices {
		devices = append(devices, pciDevice{fmt.Sprintf("10000:%02x:00.0", 0x10+i), "0x10de", "0x030200", "0x20b0", "nvidia"})
	}
	vf := pciDevice{"10000:10:00.4", "0x10de", "0x030200", "0x20b0", "nvidia"}
	sys, proc := fakeHost(t, append(devices, vf), openVersion, map[string]string{"10000:10:00.0": "Model: \t\t NVIDIA A100-SXM4-40GB\n"})
	vfDir := filepath.Join(sys, "devices", "pci0000:00", vf.address)
	if err := os.Symlink("../"+devices[0].address, filepath.Join(vfDir, "physfn")); err != nil {
		t.Fatal(err)
	}
	got := settled(t, &GPUReader{Sys: sys, Proc: proc})
	if len(got.Devices) != contract.MaxGPUDevices || got.Omitted != 0 || got.Devices[0].Model != "NVIDIA A100-SXM4-40GB" || !got.Valid() {
		t.Fatalf("virtual function listed, or wide domain lost its details: %+v", got)
	}
}

func TestGPUReaderNeverWaitsForTheDriver(t *testing.T) {
	sys, proc := fakeHost(t, []pciDevice{{"0000:41:00.0", "0x10de", "0x030200", "0x2330", "nvidia"}}, proprietaryVersion, nil)
	information := filepath.Join(proc, "driver", "nvidia", "gpus", "0000:41:00.0", "information")
	if err := os.MkdirAll(filepath.Dir(information), 0o755); err != nil {
		t.Fatal(err)
	}
	// Opening a FIFO blocks until a writer appears, like a read stuck on the driver lock.
	if err := syscall.Mkfifo(information, 0o644); err != nil {
		t.Fatal(err)
	}
	r := &GPUReader{Sys: sys, Proc: proc}
	done := make(chan contract.GPUs)
	go func() {
		r.Read()
		done <- r.Read()
	}()
	select {
	case got := <-done:
		if got.DriverVersion != "550.54.15" || len(got.Devices) != 1 || got.Devices[0].Model != "" {
			t.Fatalf("inventory while details are pending: %+v", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Read waited for the GPU information file")
	}
	w, err := os.OpenFile(information, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.WriteString(h100Information); err != nil {
		t.Fatal(err)
	}
	w.Close()
	wait(t, r)
	if got := r.Read(); got.Devices[0].Model != "NVIDIA H100 80GB HBM3" || got.Devices[0].UUID == "" {
		t.Fatalf("details not kept after the read finished: %+v", got)
	}
}

func TestGPUReaderRereadsDetailsWhenTheDriverChanges(t *testing.T) {
	sys, proc := fakeHost(t, []pciDevice{{"0000:41:00.0", "0x10de", "0x030200", "0x2330", "nvidia"}}, proprietaryVersion,
		map[string]string{"0000:41:00.0": "Model: \t\t NVIDIA H100 80GB HBM3\n"})
	r := &GPUReader{Sys: sys, Proc: proc}
	if got := settled(t, r); got.Devices[0].Model != "NVIDIA H100 80GB HBM3" || got.Devices[0].UUID != "" {
		t.Fatalf("first details: %+v", got)
	}
	// Without a UUID the details are read again only after detailRetry.
	write(t, filepath.Join(proc, "driver", "nvidia", "gpus", "0000:41:00.0", "information"), h100Information)
	if got := settled(t, r); got.Devices[0].UUID != "" {
		t.Fatalf("details reread before the retry interval: %+v", got)
	}
	r.mu.Lock()
	d := r.details["0000:41:00.0"]
	d.readAt = d.readAt.Add(-detailRetry)
	r.details["0000:41:00.0"] = d
	r.mu.Unlock()
	if got := settled(t, r); got.Devices[0].UUID != "GPU-0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0" {
		t.Fatalf("missing UUID never retried: %+v", got)
	}
	// A new driver can name the board differently.
	write(t, filepath.Join(proc, "driver", "nvidia", "gpus", "0000:41:00.0", "information"), "Model: \t\t NVIDIA H100 PCIe\n")
	write(t, filepath.Join(sys, "module", "nvidia", "version"), openVersion)
	if got := settled(t, r); got.DriverVersion != "620.73.04" || got.Devices[0].Model != "NVIDIA H100 PCIe" {
		t.Fatalf("driver change kept old details: %+v", got)
	}
}

func TestGPUReaderDropsDetailsReadUnderAnEarlierDriver(t *testing.T) {
	sys, proc := fakeHost(t, []pciDevice{{"0000:41:00.0", "0x10de", "0x030200", "0x2330", "nvidia"}}, proprietaryVersion, nil)
	information := filepath.Join(proc, "driver", "nvidia", "gpus", "0000:41:00.0", "information")
	if err := os.MkdirAll(filepath.Dir(information), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(information, 0o644); err != nil {
		t.Fatal(err)
	}
	r := &GPUReader{Sys: sys, Proc: proc}
	r.Read()
	// The driver changes while the first read is stuck.
	write(t, filepath.Join(sys, "module", "nvidia", "version"), openVersion)
	r.Read()
	w, err := os.OpenFile(information, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.WriteString("Model: \t\t NVIDIA H100 80GB HBM3\n"); err != nil {
		t.Fatal(err)
	}
	w.Close()
	wait(t, r)
	if err := os.Remove(information); err != nil {
		t.Fatal(err)
	}
	write(t, information, "Model: \t\t NVIDIA H100 PCIe\n")
	if got := r.Read(); got.Devices[0].Model != "" {
		t.Fatalf("kept details read under the earlier driver: %+v", got)
	}
	wait(t, r)
	if got := r.Read(); got.Devices[0].Model != "NVIDIA H100 PCIe" {
		t.Fatalf("details not reread under the new driver: %+v", got)
	}
}

func TestGPUReaderForgetsGPUsThatDisappear(t *testing.T) {
	gpu := pciDevice{"0000:41:00.0", "0x10de", "0x030200", "0x2330", "nvidia"}
	sys, proc := fakeHost(t, []pciDevice{gpu}, proprietaryVersion, map[string]string{gpu.address: "Model: \t\t NVIDIA H100 80GB HBM3\nGPU UUID: \t GPU-0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0\n"})
	r := &GPUReader{Sys: sys, Proc: proc}
	if got := settled(t, r); got.Devices[0].Model != "NVIDIA H100 80GB HBM3" {
		t.Fatalf("first details: %+v", got)
	}
	link := filepath.Join(sys, "bus", "pci", "devices", gpu.address)
	target, err := os.Readlink(link)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if got := r.Read(); len(got.Devices) != 0 {
		t.Fatalf("removed GPU still listed: %+v", got)
	}
	// Another board in the same slot is read afresh.
	write(t, filepath.Join(proc, "driver", "nvidia", "gpus", gpu.address, "information"), "Model: \t\t NVIDIA H200\nGPU UUID: \t GPU-1f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0\n")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if got := settled(t, r); got.Devices[0].Model != "NVIDIA H200" {
		t.Fatalf("details outlived their GPU: %+v", got)
	}
}

func TestGPUReaderKeepsTheModelWhenARetryFindsNone(t *testing.T) {
	sys, proc := fakeHost(t, []pciDevice{{"0000:41:00.0", "0x10de", "0x030200", "0x2330", "nvidia"}}, proprietaryVersion,
		map[string]string{"0000:41:00.0": "Model: \t\t NVIDIA H100 80GB HBM3\n"})
	r := &GPUReader{Sys: sys, Proc: proc}
	settled(t, r)
	if err := os.Remove(filepath.Join(proc, "driver", "nvidia", "gpus", "0000:41:00.0", "information")); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	d := r.details["0000:41:00.0"]
	d.readAt = d.readAt.Add(-detailRetry)
	r.details["0000:41:00.0"] = d
	r.mu.Unlock()
	if got := settled(t, r); got.Devices[0].Model != "NVIDIA H100 80GB HBM3" {
		t.Fatalf("retry lost the model: %+v", got)
	}
}

func TestDetailRetriesBackOff(t *testing.T) {
	now := time.Now()
	for _, test := range []struct {
		d   gpuDetails
		due bool
	}{
		{gpuDetails{uuid: "GPU-0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0", readAt: now.Add(-48 * time.Hour), reads: 1}, false},
		{gpuDetails{readAt: now.Add(-detailRetry + time.Second), reads: 1}, false},
		{gpuDetails{readAt: now.Add(-detailRetry), reads: 1}, true},
		{gpuDetails{readAt: now.Add(-detailRetry), reads: 2}, false},
		{gpuDetails{readAt: now.Add(-2 * detailRetry), reads: 2}, true},
		{gpuDetails{readAt: now.Add(-(detailRetry << maxDetailRetries) + time.Second), reads: 50}, false},
		{gpuDetails{readAt: now.Add(-(detailRetry << maxDetailRetries)), reads: 50}, true},
		{gpuDetails{readAt: now.Add(-detailRetry)}, true},
	} {
		if got := test.d.due(now); got != test.due {
			t.Errorf("%+v due = %v", test.d, got)
		}
	}
}

// feed writes to a FIFO once a reader opens it.
func feed(t *testing.T, path, content string) {
	t.Helper()
	done := make(chan error)
	go func() {
		w, err := os.OpenFile(path, os.O_WRONLY, 0)
		if err == nil {
			_, err = w.WriteString(content)
			w.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("nothing read", path)
	}
}

func TestGPUReaderDropsDetailsOfASwappedBoard(t *testing.T) {
	first := pciDevice{"0000:41:00.0", "0x10de", "0x030200", "0x2330", "nvidia"}
	second := pciDevice{"0000:42:00.0", "0x10de", "0x030200", "0x2330", "nvidia"}
	sys, proc := fakeHost(t, []pciDevice{first, second}, proprietaryVersion, nil)
	info := func(address string) string {
		return filepath.Join(proc, "driver", "nvidia", "gpus", address, "information")
	}
	for _, d := range []pciDevice{first, second} {
		if err := os.MkdirAll(filepath.Dir(info(d.address)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Mkfifo(info(d.address), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	r := &GPUReader{Sys: sys, Proc: proc}
	r.Read()
	// The first board is swapped while the background read waits on it.
	link := filepath.Join(sys, "bus", "pci", "devices", first.address)
	target, err := os.Readlink(link)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	r.Read()
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	r.Read()
	feed(t, info(first.address), h100Information)
	feed(t, info(second.address), "Model: \t\t NVIDIA H100 80GB HBM3\n")
	wait(t, r)
	for _, d := range []pciDevice{first, second} {
		if err := os.Remove(info(d.address)); err != nil {
			t.Fatal(err)
		}
	}
	write(t, info(first.address), "Model: \t\t NVIDIA H200\nGPU UUID: \t GPU-1f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0\n")
	write(t, info(second.address), "Model: \t\t NVIDIA H100 80GB HBM3\n")
	if got := settled(t, r); got.Devices[0].Model != "NVIDIA H200" || got.Devices[0].UUID != "GPU-1f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0" {
		t.Fatalf("swapped board kept the earlier board's details: %+v", got)
	}
}

func TestGPUReaderKeepsHealthyDetailsWhileAnotherGPUFlaps(t *testing.T) {
	flaky := pciDevice{"0000:41:00.0", "0x10de", "0x030200", "0x2330", "nvidia"}
	healthy := pciDevice{"0000:42:00.0", "0x10de", "0x030200", "0x2330", "nvidia"}
	sys, proc := fakeHost(t, []pciDevice{flaky, healthy}, proprietaryVersion, map[string]string{healthy.address: "Model: \t\t NVIDIA H100 80GB HBM3\n"})
	information := filepath.Join(proc, "driver", "nvidia", "gpus", flaky.address, "information")
	if err := os.MkdirAll(filepath.Dir(information), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(information, 0o644); err != nil {
		t.Fatal(err)
	}
	r := &GPUReader{Sys: sys, Proc: proc}
	r.Read()
	// The flaky GPU drops off the bus and returns while its read is slow.
	link := filepath.Join(sys, "bus", "pci", "devices", flaky.address)
	target, err := os.Readlink(link)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	r.Read()
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	feed(t, information, h100Information)
	wait(t, r)
	if err := os.Remove(information); err != nil {
		t.Fatal(err)
	}
	write(t, information, "Model: \t\t NVIDIA H200\n")
	got := r.Read()
	if got.Devices[1].Model != "NVIDIA H100 80GB HBM3" || got.Devices[0].Model != "" {
		t.Fatalf("flapping GPU discarded a healthy GPU's details, or kept its own: %+v", got)
	}
	// The flaky GPU's details are read afresh.
	wait(t, r)
	if got := r.Read(); got.Devices[0].Model != "NVIDIA H200" {
		t.Fatalf("returned GPU not read again: %+v", got)
	}
}

func TestGPUReaderTreatsAnotherDeviceInTheSlotAsANewBoard(t *testing.T) {
	gpu := pciDevice{"0000:41:00.0", "0x10de", "0x030200", "0x2330", "nvidia"}
	sys, proc := fakeHost(t, []pciDevice{gpu}, proprietaryVersion, map[string]string{gpu.address: h100Information})
	r := &GPUReader{Sys: sys, Proc: proc}
	if got := settled(t, r); got.Devices[0].UUID == "" {
		t.Fatalf("first details: %+v", got)
	}
	// Swapped between two scans: only the device ID changed.
	write(t, filepath.Join(sys, "devices", "pci0000:00", gpu.address, "device"), "0x2335\n")
	write(t, filepath.Join(proc, "driver", "nvidia", "gpus", gpu.address, "information"), "Model: \t\t NVIDIA H200\nGPU UUID: \t GPU-1f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0\n")
	if got := settled(t, r); got.Devices[0].Model != "NVIDIA H200" || got.Devices[0].UUID != "GPU-1f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0" {
		t.Fatalf("new board kept the earlier board's details: %+v", got)
	}
}

func TestGPUReaderRereadsAGPUReboundToTheDriver(t *testing.T) {
	gpu := pciDevice{"0000:41:00.0", "0x10de", "0x030200", "0x2330", "nvidia"}
	sys, proc := fakeHost(t, []pciDevice{gpu}, proprietaryVersion, map[string]string{gpu.address: h100Information})
	r := &GPUReader{Sys: sys, Proc: proc}
	if got := settled(t, r); got.Devices[0].UUID == "" {
		t.Fatalf("first details: %+v", got)
	}
	driver := filepath.Join(sys, "devices", "pci0000:00", gpu.address, "driver")
	rebind := func(to string) {
		t.Helper()
		if err := os.Remove(driver); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("../../../bus/pci/drivers/"+to, driver); err != nil {
			t.Fatal(err)
		}
	}
	rebind("vfio-pci")
	if got := r.Read(); got.Devices[0].KernelDriver != "vfio-pci" || got.Devices[0].Model != "" {
		t.Fatalf("GPU on another driver kept NVIDIA details: %+v", got)
	}
	rebind("nvidia")
	write(t, filepath.Join(proc, "driver", "nvidia", "gpus", gpu.address, "information"), "Model: \t\t NVIDIA H200\nGPU UUID: \t GPU-1f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0\n")
	if got := settled(t, r); got.Devices[0].Model != "NVIDIA H200" {
		t.Fatalf("rebound GPU kept its earlier details: %+v", got)
	}
}
