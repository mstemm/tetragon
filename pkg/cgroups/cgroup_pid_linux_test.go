// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

//go:build linux

package cgroups

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/cilium/tetragon/pkg/option"
)

func setPIDTestCgroupConfig(t *testing.T, mode CgroupModeCode, hierarchy uint32, controller string) {
	t.Helper()
	oldMode, oldHierarchy, oldIdx, oldControllers := cgroupMode, cgrpHierarchy, cgrpv1SubsystemIdx, CgroupControllers
	t.Cleanup(func() {
		cgroupMode, cgrpHierarchy, cgrpv1SubsystemIdx, CgroupControllers = oldMode, oldHierarchy, oldIdx, oldControllers
	})
	cgroupMode, cgrpHierarchy, cgrpv1SubsystemIdx = mode, hierarchy, 0
	CgroupControllers = []CgroupController{{Name: controller, Idx: 0, Active: controller != ""}}
}

func setPIDTestResolver(t *testing.T, resolver func(string) (string, error)) {
	t.Helper()
	oldResolver, oldEnableCRI := resolveCgroupPath, option.Config.EnableCRI
	t.Cleanup(func() {
		resolveCgroupPath, option.Config.EnableCRI = oldResolver, oldEnableCRI
	})
	resolveCgroupPath, option.Config.EnableCRI = resolver, resolver != nil
}

func setPIDTestIDLookup(t *testing.T, lookup func(string) (uint64, error)) {
	t.Helper()
	oldLookup := getCgroupIDFromPath
	t.Cleanup(func() { getCgroupIDFromPath = oldLookup })
	getCgroupIDFromPath = lookup
}

func TestCgroupIDFromPID(t *testing.T) {
	const pid = 123
	id := strings.Repeat("a", 64)
	scope := "cri-containerd-" + id + ".scope"
	hostPath := "/kubepods.slice/kubepods-burstable.slice/" + scope
	root := t.TempDir()
	oldProcFS := option.Config.ProcFS
	t.Cleanup(func() { option.Config.ProcFS = oldProcFS })
	option.Config.ProcFS = root
	procDir := filepath.Join(root, "123")
	require.NoError(t, os.Mkdir(procDir, 0755))
	cgroupFile := filepath.Join(procDir, "cgroup")

	tests := []struct {
		name       string
		data       string
		mode       CgroupModeCode
		hierarchy  uint32
		controller string
		hostPath   string
		subgroup   string
		wantErr    string
	}{
		{"v2 namespace relative", "0::/../../../kubepods-burstable.slice/" + scope + "\n", CGROUP_UNIFIED, 0, "", hostPath, "", ""},
		{"v2 subgroup", "0::/../../" + scope + "/system.slice/example.service\n", CGROUP_UNIFIED, 0, "", hostPath, "system.slice/example.service", ""},
		{"v1 combined controllers", "3:cpu,cpuacct:/other\n7:cpu,memory:/../../" + scope + "/child\n", CGROUP_LEGACY, 7, "memory", hostPath, "child", ""},
		{"hybrid", "0::/other\n7:memory:/../../" + scope + "\n", CGROUP_HYBRID, 7, "memory", hostPath, "", ""},
		{"missing id", "0::/kubepods.slice/unknown\n", CGROUP_UNIFIED, 0, "", hostPath, "", "container ID missing"},
		{"ambiguous ids", "0::/" + scope + "/" + strings.Repeat("b", 64) + "\n", CGROUP_UNIFIED, 0, "", hostPath, "", "ambiguous container"},
		{"mismatched scope", "0::/" + scope + "\n", CGROUP_UNIFIED, 0, "", "/other/" + strings.Repeat("b", 64), "", "does not match"},
		{"relative CRI path", "0::/" + scope + "\n", CGROUP_UNIFIED, 0, "", "other/" + scope, "", ""},
		{"unsafe CRI path", "0::/" + scope + "\n", CGROUP_UNIFIED, 0, "", "../" + scope, "", "invalid container cgroup"},
		{"subgroup traversal", "0::/" + scope + "/../other\n", CGROUP_UNIFIED, 0, "", hostPath, "", "invalid subgroup"},
		{"missing hierarchy", "8:memory:/x\n", CGROUP_LEGACY, 7, "memory", hostPath, "", "failed to find"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setPIDTestCgroupConfig(t, tt.mode, tt.hierarchy, tt.controller)
			require.NoError(t, os.WriteFile(cgroupFile, []byte(tt.data), 0644))
			setPIDTestResolver(t, func(got string) (string, error) {
				require.Equal(t, id, got)
				return tt.hostPath, nil
			})
			setPIDTestIDLookup(t, func(path string) (uint64, error) {
				expected := filepath.Join(root, "1/root/sys/fs/cgroup")
				if tt.mode != CGROUP_UNIFIED {
					expected = filepath.Join(expected, tt.controller)
				}
				require.Equal(t, filepath.Join(expected, tt.hostPath, tt.subgroup), path)
				return 42, nil
			})
			got, containerID, err := cgroupIDFromPID(pid)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
			} else {
				require.NoError(t, err)
				require.EqualValues(t, 42, got)
				require.Equal(t, id, containerID)
			}
		})
	}
}

func TestCgroupIDFromPIDErrors(t *testing.T) {
	setPIDTestCgroupConfig(t, CGROUP_UNIFIED, 0, "")
	const pid = 123
	id := strings.Repeat("a", 64)
	scope := "cri-containerd-" + id + ".scope"
	root := t.TempDir()
	oldProcFS := option.Config.ProcFS
	t.Cleanup(func() { option.Config.ProcFS = oldProcFS })
	option.Config.ProcFS = root
	procDir := filepath.Join(root, "123")
	require.NoError(t, os.Mkdir(procDir, 0755))
	file := filepath.Join(procDir, "cgroup")
	initial := "0::/" + scope + "/child\n"
	setPIDTestResolver(t, func(string) (string, error) { return "/" + scope, nil })
	setPIDTestIDLookup(t, func(string) (uint64, error) { return 42, nil })

	t.Run("process unavailable", func(t *testing.T) {
		_, _, err := cgroupIDFromPID(pid)
		require.ErrorIs(t, err, os.ErrNotExist)
	})
	t.Run("resolver error", func(t *testing.T) {
		require.NoError(t, os.WriteFile(file, []byte(initial), 0644))
		sentinel := errors.New("CRI unavailable")
		setPIDTestResolver(t, func(string) (string, error) {
			return "", sentinel
		})
		_, _, err := cgroupIDFromPID(pid)
		require.ErrorIs(t, err, sentinel)
	})
	t.Run("direct path", func(t *testing.T) {
		setPIDTestResolver(t, func(string) (string, error) {
			t.Fatal("CRI is disabled")
			return "", nil
		})
		option.Config.EnableCRI = false
		require.NoError(t, os.WriteFile(file, []byte(initial), 0644))
		setPIDTestIDLookup(t, func(path string) (uint64, error) {
			require.Equal(t, filepath.Join(root, "1/root/sys/fs/cgroup", scope, "child"), path)
			return 42, nil
		})
		got, containerID, err := cgroupIDFromPID(pid)
		require.NoError(t, err)
		require.EqualValues(t, 42, got)
		require.Equal(t, id, containerID)
	})
	t.Run("direct path traversal", func(t *testing.T) {
		setPIDTestResolver(t, nil)
		require.NoError(t, os.WriteFile(file, []byte(fmt.Sprintf("0::/../../%s\n", scope)), 0644))
		setPIDTestIDLookup(t, func(string) (uint64, error) {
			t.Fatal("must not resolve path outside cgroup root")
			return 0, nil
		})
		_, _, err := cgroupIDFromPID(pid)
		require.ErrorContains(t, err, "requires CRI")
	})
	t.Run("unavailable resolver", func(t *testing.T) {
		setPIDTestResolver(t, nil)
		option.Config.EnableCRI = true
		require.NoError(t, os.WriteFile(file, []byte(initial), 0644))
		got, containerID, err := cgroupIDFromPID(pid)
		require.NoError(t, err)
		require.EqualValues(t, 42, got)
		require.Equal(t, id, containerID)
	})
	t.Run("direct path without container", func(t *testing.T) {
		setPIDTestResolver(t, nil)
		require.NoError(t, os.WriteFile(file, []byte("0::/system.slice/service\n"), 0644))
		got, containerID, err := cgroupIDFromPID(pid)
		require.NoError(t, err)
		require.EqualValues(t, 42, got)
		require.Empty(t, containerID)
	})
}

func TestCgroupIDFromPIDForContainer(t *testing.T) {
	setPIDTestCgroupConfig(t, CGROUP_UNIFIED, 0, "")
	root := t.TempDir()
	pidDir := filepath.Join(root, "123")
	cgroupRoot := filepath.Join(root, "1/root/sys/fs/cgroup")
	id := strings.Repeat("a", 64)
	scope := "cri-containerd-" + id + ".scope"
	require.NoError(t, os.MkdirAll(pidDir, 0755))
	require.NoError(t, os.MkdirAll(filepath.Join(cgroupRoot, scope), 0755))
	require.NoError(t, os.WriteFile(filepath.Join(pidDir, "cgroup"), []byte("0::/"+scope+"\n"), 0644))

	setPIDTestIDLookup(t, func(path string) (uint64, error) {
		require.Contains(t, []string{filepath.Join(cgroupRoot, scope), filepath.Join(cgroupRoot, "service")}, path)
		return 42, nil
	})
	oldProcFS, oldEnableCRI := option.Config.ProcFS, option.Config.EnableCRI
	t.Cleanup(func() { option.Config.ProcFS, option.Config.EnableCRI = oldProcFS, oldEnableCRI })
	option.Config.ProcFS, option.Config.EnableCRI = root, false

	wantID, err := CgroupIDFromPID(123)
	require.NoError(t, err)
	gotID, err := CgroupIDFromPIDForContainer(123, id[:31])
	require.NoError(t, err)
	require.Equal(t, wantID, gotID)
	_, err = CgroupIDFromPIDForContainer(123, strings.Repeat("b", 31))
	require.ErrorContains(t, err, "container changed")

	require.NoError(t, os.Mkdir(filepath.Join(cgroupRoot, "service"), 0755))
	require.NoError(t, os.WriteFile(filepath.Join(pidDir, "cgroup"), []byte("0::/service\n"), 0644))
	_, err = CgroupIDFromPID(123)
	require.NoError(t, err)
	_, err = CgroupIDFromPIDForContainer(123, id[:31])
	require.ErrorContains(t, err, "container changed")
}
