package gvisor

import (
	"os"
	"regexp"
	"slices"
	"strings"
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
	if !slices.IsSortedFunc(supported, func(a, b [3]int) int { return slices.Compare(a[:], b[:]) }) {
		t.Fatal("drivers are not sorted, which NVIDIADriversNear needs")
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

func TestNVIDIADriversNear(t *testing.T) {
	drivers := NVIDIADrivers()
	branch := func(d string) string { return strings.SplitN(d, ".", 2)[0] }
	oldest := branch(drivers[0])
	same := NVIDIADriversNear(oldest + ".1.1")
	for _, d := range drivers {
		if slices.Contains(same, d) != (branch(d) == oldest) {
			t.Fatalf("near %s.1.1: %v", oldest, same)
		}
	}
	// Without a supported driver in the branch: the newest of each branch.
	want := map[string]string{}
	for _, d := range drivers {
		want[branch(d)] = d
	}
	for _, unknown := range []string{"999.99.99", "", "535.129.03.1"} {
		near := NVIDIADriversNear(unknown)
		if len(near) != len(want) {
			t.Fatalf("near %q: %v", unknown, near)
		}
		for _, d := range near {
			if want[branch(d)] != d {
				t.Fatalf("near %q: %s is not the newest of its branch", unknown, d)
			}
		}
	}
}
