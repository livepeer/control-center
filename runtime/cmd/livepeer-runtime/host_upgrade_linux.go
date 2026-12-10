package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"syscall"
)

func hostUpgrade(ctx context.Context, args []string) error {
	if len(args) != 1 && len(args) != 5 {
		return errors.New("host-upgrade requires an installation path or the full host upgrade arguments")
	}
	bundle, err := os.Open("/usr/local/share/livepeer/host-components.tar")
	if err != nil {
		return err
	}
	defer bundle.Close()
	const script = `
set -euo pipefail
stage=$(mktemp -d /run/livepeer-host-components.XXXXXX)
trap 'rm -rf -- "$stage"' EXIT
tar -xf - --no-same-owner -C "$stage"
source "$stage/bootstrap-livepeer.sh"
if (( $# == 1 )); then
  INSTALL_DIR=$1 check_host_upgrade_paths
  exit
fi
upgrade_host_components "$@"
`
	shellArgs := append([]string{"-c", script, "livepeer-host-upgrade"}, args...)
	cmd := exec.CommandContext(ctx, "/bin/bash", shellArgs...)
	// System Upgrade Controller mounts the selected node's root at /host.
	cmd.SysProcAttr = &syscall.SysProcAttr{Chroot: "/host"}
	cmd.Dir = "/"
	cmd.Env = []string{
		"HOME=/root",
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"LIVEPEER_UPGRADE_JOB=" + os.Getenv("LIVEPEER_UPGRADE_JOB"),
	}
	cmd.Stdin = bundle
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}
