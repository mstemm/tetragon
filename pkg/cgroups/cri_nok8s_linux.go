// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build linux && nok8s

package cgroups

func resolveContainerCgroupPath(string) (string, error) {
	return "", nil
}
