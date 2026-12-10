package machineconfig

import (
	"fmt"
	"slices"
)

func k3sVersionParts(version string) ([4]uint64, bool) {
	var parts [4]uint64
	const layout = "v%d.%d.%d+k3s%d"
	_, err := fmt.Sscanf(version, layout, &parts[0], &parts[1], &parts[2], &parts[3])
	return parts, err == nil && fmt.Sprintf(layout, parts[0], parts[1], parts[2], parts[3]) == version
}

func planK3sVersion(observed, release, issued string, enabled bool) (string, bool) {
	current, _ := k3sVersionParts(observed)
	target, valid := k3sVersionParts(release)
	newerRelease := slices.Compare(target[:], current[:]) > 0
	alreadyIssued := observed == release && issued == release
	if enabled && valid && (newerRelease || alreadyIssued) &&
		target[0] == current[0] &&
		target[1]-current[1] <= 1 {
		return release, true
	}
	return observed, false
}
