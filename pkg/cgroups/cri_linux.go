// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build linux && !nok8s

package cgroups

import (
	"context"

	"github.com/cilium/tetragon/pkg/cri"
)

func resolveContainerCgroupPath(id string) (string, error) {
	ctx := context.Background()
	client, err := cri.GetClient(ctx)
	if err != nil {
		return "", err
	}
	return cri.CgroupPath(ctx, client, id)
}
