package machineconfig

import (
	"encoding/json"
	"errors"

	"github.com/livepeer/control-center/runtime/artifact"
	"github.com/livepeer/control-center/runtime/onchain"
)

type appliedWorkload struct {
	Runtime
	manifest    string
	upgradePlan string
}

func ReadApplied(data []byte) (Runtime, string, error) {
	workload, err := readAppliedWorkload(data)
	return workload.Runtime, workload.manifest, err
}

func readAppliedWorkload(data []byte) (appliedWorkload, error) {
	var workload appliedWorkload
	files, err := artifact.Read(data)
	if err != nil {
		return workload, err
	}
	metadata, manifest := files["runtime.json"], files["system/node/orchestrator.yaml"]
	if len(metadata) > 1<<20 || len(manifest) > 1<<20 {
		return workload, errors.New("invalid stored Node configuration")
	}
	if err = json.Unmarshal(metadata, &workload.Runtime); err != nil {
		return workload, err
	}
	if len(manifest) == 0 || workload.ConfigDigest == "" {
		return workload, errors.New("stored bundle has no Node workload or digest")
	}
	workload.manifest = string(manifest)
	workload.upgradePlan = string(files["upgrade-plan/plan.yaml"])
	return workload, nil
}

// wait keeps the published workload serving until the machine is admitted to
// digest.
func (w appliedWorkload) wait(state *State, digest string) {
	w.hold(state)
	if state.WaitingDigest != digest {
		// An administrator admitted the machine to another workload. A pause
		// stays: it is for the rollout, whatever the machine waits for.
		state.AdmittedDigest = ""
	}
	state.WaitingDigest = digest
	// The published bundle can still ask for a drain that has ended.
	state.HeldDrainRequested = false
	state.PendingConfigDigest = ""
	state.RolloutReason = ""
}

func (w appliedWorkload) hold(state *State) {
	state.HeldOrchestrator = w.manifest
	state.HeldOnchain = onchainJSON(w.Onchain)
	if state.HeldUpgradePlan == "" {
		state.HeldUpgradePlan = w.upgradePlan
		// Only a host update in progress asks for a drain without a target.
		// Any other drain is the state's to ask for, and can have ended.
		state.HeldDrainRequested = w.DrainRequested && w.DrainTarget == ""
	}
}

// HeldOnchainGeneration returns the onchain settings that a waiting machine
// serves, or 0 for a machine that is meant to run the current ones.
func (s State) HeldOnchainGeneration() int64 {
	var held onchain.Config
	if !s.Waiting() || json.Unmarshal([]byte(s.HeldOnchain), &held) != nil {
		return 0
	}
	return held.Generation
}
