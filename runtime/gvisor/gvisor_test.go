package gvisor

import (
	"os"
	"regexp"
	"slices"
	"testing"

	"github.com/livepeer/control-center/runtime/contract"
)

func TestReleaseMatchesTheInstaller(t *testing.T) {
	b, err := os.ReadFile("../bootstrap-livepeer.sh")
	if err != nil {
		t.Fatal(err)
	}
	pinned := regexp.MustCompile(`(?m)^GVISOR_VERSION='([^']+)'$`).FindAllSubmatch(b, -1)
	if len(pinned) != 1 || string(pinned[0][1]) != Version() {
		t.Fatalf("nvidia-drivers.json describes %s, but the installer pins %q; run tools/gvisor-nvidia-drivers.py", Version(), pinned)
	}
}

func TestNVIDIADrivers(t *testing.T) {
	drivers := NVIDIADrivers()
	for _, d := range drivers {
		if !contract.GPUDriverVersion.MatchString(d) || !SupportsNVIDIADriver(d) {
			t.Fatalf("unexpected driver %q", d)
		}
	}
	if len(slices.Compact(slices.Clone(drivers))) != len(drivers) {
		t.Fatal("duplicate drivers")
	}
	drivers[0] = "mutated"
	if NVIDIADrivers()[0] == "mutated" {
		t.Fatal("callers can change the list")
	}
	for _, unsupported := range []string{"", "535", "535.129.0", "535.129.03 ", "+535.129.03", "535.129.03.1", "999.99.99"} {
		if SupportsNVIDIADriver(unsupported) {
			t.Fatalf("supports %q", unsupported)
		}
	}
	// runsc compares versions as numbers.
	if !SupportsNVIDIADriver("535.129.3") || !slices.Contains(drivers, "620.30.00") || !SupportsNVIDIADriver("620.30") {
		t.Fatal("equal versions written differently are not supported")
	}
}
