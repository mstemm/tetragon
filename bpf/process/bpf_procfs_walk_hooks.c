// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Tetragon */

#include "vmlinux.h"
#include "api.h"
#include "bpf_tracing.h"

#include "compiler.h"
#include "bpf_helpers.h"
#include "bpf_cgroup.h"

char _license[] __attribute__((section("license"), used)) = "Dual BSD/GPL";
#ifdef VMLINUX_KERNEL_VERSION
int _version __attribute__((section(("version")), used)) =
	VMLINUX_KERNEL_VERSION;
#endif

/*
 * Mapping from (global) pid to cgroup id, populated whenever /proc/<pid>/comm
 * (or stat/status) is read. Tetragon reads these for every process while
 * walking procfs at startup, so user space can use this map to find the
 * cgroup id of a process instead of parsing /proc/<pid>/cgroup.
 */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 32768);
	__type(key, __u32);
	__type(value, __u64);
} procfs_walk_pid_cgroupid SEC(".maps");

/*
 * proc_task_name() prints a task's name into /proc/<pid>/comm, and also
 * /proc/<pid>/stat and /proc/<pid>/status (and their task/<tid>/ variants).
 * The kernel holds a reference to the task while calling it.
 */
__attribute__((section("kprobe/proc_task_name"), used)) int
BPF_KPROBE(tg_procfs_walk_proc_task_name, struct seq_file *m, struct task_struct *task)
{
	struct tetragon_conf *conf;
	struct cgroup *cgrp;
	__u32 error_flags = 0;
	__u64 cgrpid;
	__u32 pid = 0;
	int zero = 0;

	conf = map_lookup_elem(&tg_conf_map, &zero);
	if (!conf || !conf->cgrp_fs_magic || conf->procfs_walk_disabled)
		return 0;

	if (!task)
		return 0;

	cgrp = get_task_cgroup(task, conf->cgrp_fs_magic, conf->tg_cgrpv1_subsys_idx, &error_flags);
	if (!cgrp)
		return 0;

	cgrpid = get_cgroup_id(cgrp);
	if (!cgrpid)
		return 0;

	probe_read_kernel(&pid, sizeof(pid), _(&task->pid));
	if (!pid)
		return 0;

	map_update_elem(&procfs_walk_pid_cgroupid, &pid, &cgrpid, BPF_ANY);
	return 0;
}
