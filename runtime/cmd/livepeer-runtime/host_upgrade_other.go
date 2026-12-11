//go:build !linux

package main

import (
	"context"
	"errors"
)

func hostUpgrade(context.Context, []string) error {
	return errors.New("host-upgrade requires a Linux node")
}
