// Package gvisor describes the gVisor release that Runtime installs on machines.
package gvisor

import (
	_ "embed"
	"encoding/json"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// nvidia-drivers.json is written by tools/gvisor-nvidia-drivers.py from the
// pinned release's `runsc nvproxy list-supported-drivers`; CI checks it.
//
//go:embed nvidia-drivers.json
var raw []byte

type releaseFile struct {
	GVisor        string   `json:"gvisor"`
	NVIDIADrivers []string `json:"nvidia_drivers"`
}

var release, supported = func() (releaseFile, [][3]int) {
	var r releaseFile
	if err := json.Unmarshal(raw, &r); err != nil || r.GVisor == "" || len(r.NVIDIADrivers) == 0 {
		panic("gvisor: invalid nvidia-drivers.json")
	}
	versions := make([][3]int, len(r.NVIDIADrivers))
	for i, d := range r.NVIDIADrivers {
		v, ok := driverVersion(d)
		if !ok {
			panic("gvisor: invalid driver version " + d)
		}
		versions[i] = v
	}
	return r, versions
}()

var decimal = regexp.MustCompile(`^[0-9]{1,9}$`)

// driverVersion parses an NVIDIA driver version as runsc does: two or three
// decimal parts, a missing patch counting as 0, so "620.30" is "620.30.00".
func driverVersion(s string) ([3]int, bool) {
	var v [3]int
	parts := strings.Split(s, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return v, false
	}
	for i, p := range parts {
		if !decimal.MatchString(p) {
			return v, false
		}
		v[i], _ = strconv.Atoi(p)
	}
	return v, true
}

// Version is the gVisor release that the installer pins, such as
// "release-20261207.2".
func Version() string { return release.GVisor }

// SupportsNVIDIADriver reports whether that release's nvproxy, which gives
// sandboxes GPU access, accepts an NVIDIA kernel driver version. nvproxy
// accepts only listed versions, compared as numbers.
func SupportsNVIDIADriver(version string) bool {
	v, ok := driverVersion(version)
	return ok && slices.Contains(supported, v)
}

// NVIDIADrivers lists the driver versions that release supports, oldest first,
// as runsc prints them.
func NVIDIADrivers() []string { return slices.Clone(release.NVIDIADrivers) }

// NVIDIADriversNear lists the supported driver versions an operator could
// change version to: those of its branch, such as 580, or, when the release
// supports none there, the newest of every branch. Some listed versions are
// ARM64-only builds, which the list does not mark.
func NVIDIADriversNear(version string) []string {
	want, known := driverVersion(version)
	var branch, newest []string
	for i, d := range release.NVIDIADrivers {
		if known && supported[i][0] == want[0] {
			branch = append(branch, d)
		}
		if i+1 == len(supported) || supported[i+1][0] != supported[i][0] {
			newest = append(newest, d)
		}
	}
	if len(branch) > 0 {
		return branch
	}
	return newest
}
