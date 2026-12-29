/**
 * This file is part of Darling.
 *
 * Copyright (C) 2026 Lubos Dolezel
 *
 * Darling is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * Darling is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with Darling.  If not, see <http://www.gnu.org/licenses/>.
 */

// The guest's RLIMIT_DATA.
//
// XNU keeps RLIMIT_DATA apart from Linux.  bsd/kern/kern_resource.c
// (dosetrlimit) hands the new soft limit to vm_map_set_data_limit(), which
// refuses it with EINVAL when it is below the process's VM map size
// (osfmk/vm/vm_map.c); vm_map_enter() then checks the map's size against
// data_limit for every new mapping and fails it with KERN_NO_SPACE (ENOMEM)
// when it would exceed the limit.  On macOS 27 arm64 every process's VM map
// includes the large dyld shared cache and its guard regions, so limits like
// 1 GiB are rejected with EINVAL just as any other limit below the map size.
//
// The host's RLIMIT_DATA must not stand in for the guest's: Linux enforces
// it only on private writable mappings, and modifying it would weaken an
// externally imposed sandbox limit (or make a guest's limit bound its host).
// The guest's values are kept here instead.  getrlimit answers them, setrlimit
// applies XNU's checks (including the host hard limit as an absolute
// ceiling), and the mapping paths enforce the soft limit against the guest's
// VM map size.  The host's RLIMIT_DATA is only read, never written.
//
// The guest's values survive fork through this memory and execve through
// __mldr_rlimit_data, which mldr hands to the new image.

#include <darling/emulation/xnu_syscall/bsd/helper/misc/datalimit.h>

#include <sys/errno.h>
#include <stddef.h>
#include <libsimple/lock.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/common/simple.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/fcntl/open.h>
#include <darling/emulation/conversion/misc/getrlimit.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/geteuid.h>

#include <elfcalls.h>

extern struct elf_calls* _elfcalls;

enum {
	datalimit_state_host,
	datalimit_state_guest,
};

static libsimple_lock_t datalimit_lock = LIBSIMPLE_LOCK_INITIALIZER;
static int datalimit_host_loaded;
static int datalimit_inherited_checked;
static int datalimit_ready;
static int datalimit_state;
static unsigned long long datalimit_cur;   // Darwin values
static unsigned long long datalimit_max;
// The Darwin value of the host's hard limit: a guest can never raise its hard
// limit above it, whoever the guest is.
static unsigned long long datalimit_host_max;
// Read without the lock by the mapping paths; 1 only when the guest itself
// set a finite soft limit.  A host-imposed limit is Linux's to enforce.
static int datalimit_limited;

static unsigned long long datalimit_virtual_size(void);

static void datalimit_init_locked(void)
{
	struct xnu_rlimit host;

	if (datalimit_ready)
		return;

	if (!datalimit_host_loaded) {
		unsigned long long cur = XNU_RLIM_INFINITY, max = XNU_RLIM_INFINITY;

		host.rlim_cur = LINUX_RLIM_INFINITY;
		host.rlim_max = LINUX_RLIM_INFINITY;
		if (LINUX_SYSCALL(__NR_prlimit64, 0, LINUX_RLIMIT_DATA, 0, &host) == 0) {
			cur = rlim_linux_to_bsd(host.rlim_cur);
			max = rlim_linux_to_bsd(host.rlim_max);
			if (cur > max)
				cur = max;
		}
		datalimit_host_max = max;
		datalimit_cur = cur;
		datalimit_max = max;
		datalimit_state = datalimit_state_host;
		datalimit_host_loaded = 1;
	}

	// The values the exec'ing process passed on through mldr; clamped to what
	// the host's hard limit allows. _elfcalls is set up during the image's
	// initializers, so this is retried on the next call while it is unset.
	if (!datalimit_inherited_checked && _elfcalls != NULL) {
		datalimit_inherited_checked = 1;
		if (_elfcalls->inherited_rlimit_data != NULL &&
				datalimit_state == datalimit_state_host) {
			unsigned long long inherited[2];
			if (_elfcalls->inherited_rlimit_data(inherited) == 0 &&
					inherited[0] <= inherited[1] && inherited[1] <= XNU_RLIM_INFINITY) {
				unsigned long long cur = inherited[0], max = inherited[1];
				if (max > datalimit_host_max)
					max = datalimit_host_max;
				if (cur > max)
					cur = max;
				datalimit_cur = cur;
				datalimit_max = max;
				datalimit_state = datalimit_state_guest;
			}
		}
	}

	__atomic_store_n(&datalimit_limited,
			datalimit_state == datalimit_state_guest && datalimit_cur != XNU_RLIM_INFINITY,
			__ATOMIC_RELEASE);
	__atomic_store_n(&datalimit_ready,
			datalimit_host_loaded && datalimit_inherited_checked,
			__ATOMIC_RELEASE);
}

long datalimit_get(struct xnu_rlimit* rlp)
{
	libsimple_lock_lock(&datalimit_lock);
	datalimit_init_locked();
	rlp->rlim_cur = datalimit_cur;
	rlp->rlim_max = datalimit_max;
	libsimple_lock_unlock(&datalimit_lock);
	return 0;
}

long datalimit_set(const struct xnu_rlimit* rlp)
{
	unsigned long long cur = rlp->rlim_cur, max = rlp->rlim_max;
	unsigned long long old_max, vsize;
	long ret = 0;

	libsimple_lock_lock(&datalimit_lock);
	datalimit_init_locked();

	// dosetrlimit() checks the soft against the hard limit before anything
	// else (EINVAL), then raising either above the current hard limit
	// (EPERM for anyone but root).
	if (cur > max) {
		ret = -EINVAL;
		goto out;
	}

	old_max = datalimit_max;
	if (cur > old_max || max > old_max) {
		if (sys_geteuid() != 0) {
			ret = -EPERM;
			goto out;
		}
		// The host's hard limit is an external boundary; the guest does not
		// get to exceed it even as root.
		if (max > datalimit_host_max) {
			ret = -EPERM;
			goto out;
		}
	}

	// vm_map_set_data_limit(): the soft limit cannot be lowered below the
	// VM map's current size (EINVAL).
	vsize = datalimit_virtual_size();
	if (cur != XNU_RLIM_INFINITY && vsize != 0 && cur < vsize) {
		ret = -EINVAL;
		goto out;
	}

	datalimit_cur = cur;
	datalimit_max = max;
	datalimit_state = datalimit_state_guest;
	__atomic_store_n(&datalimit_limited, cur != XNU_RLIM_INFINITY, __ATOMIC_RELEASE);

out:
	libsimple_lock_unlock(&datalimit_lock);
	return ret;
}

int datalimit_exec_env(char* buf, unsigned long size)
{
	int have = 0;

	libsimple_lock_lock(&datalimit_lock);
	datalimit_init_locked();
	if (datalimit_state == datalimit_state_guest) {
		__simple_snprintf(buf, size, "__mldr_rlimit_data=%llu,%llu",
				datalimit_cur, datalimit_max);
		have = 1;
	}
	libsimple_lock_unlock(&datalimit_lock);

	return have;
}

void datalimit_postfork_child(void)
{
	// the forking thread may not be the one that held the lock
	libsimple_lock_init(&datalimit_lock);
}

// The size of the guest's VM map, in bytes: /proc/self/stat's vsize (field
// 23), the same number proc_pidinfo(PROC_PIDTASKINFO).pti_virtual_size
// reports.  0 when it cannot be read.
static unsigned long long datalimit_virtual_size(void)
{
	char buf[1024];
	int fd, n;
	char* p;
	char* close = NULL;
	unsigned long long value = 0;

	fd = LINUX_SYSCALL(__NR_openat, -100 /* AT_FDCWD */, "/proc/self/stat",
			LINUX_O_RDONLY | LINUX_O_CLOEXEC, 0);
	if (fd < 0)
		return 0;

	n = LINUX_SYSCALL(__NR_read, fd, buf, sizeof(buf) - 1);
	LINUX_SYSCALL(__NR_close, fd);
	if (n <= 0)
		return 0;
	buf[n] = '\0';

	// The command name (field 2) is parenthesized and may itself contain
	// spaces and parentheses; fields after it contain no ')'.
	for (p = buf; *p != '\0'; p++) {
		if (*p == ')')
			close = p;
	}
	if (close == NULL)
		return 0;

	// Skip fields 3 through 22; field 23 is vsize.
	p = close + 1;
	for (int field = 3; field < 23; field++) {
		while (*p == ' ')
			p++;
		while (*p != '\0' && *p != ' ' && *p != '\n')
			p++;
	}
	while (*p == ' ')
		p++;
	while (*p >= '0' && *p <= '9') {
		value = value * 10 + (unsigned long long)(*p - '0');
		p++;
	}
	__simple_fprintf(2, "DLDBG vsize_parse n=%d value=%llu line=%.80s\n", n, value, buf);
	return value;
}

// Bytes of [address, end) currently mapped according to /proc/self/maps.
static unsigned long long datalimit_mapped_bytes(unsigned long long address, unsigned long long end)
{
	int fd;
	unsigned long long mapped = 0;
	char buf[4096];
	char line[512];
	size_t line_len = 0;
	int overflow = 0;
	int n;

	fd = LINUX_SYSCALL(__NR_openat, -100 /* AT_FDCWD */, "/proc/self/maps",
			LINUX_O_RDONLY | LINUX_O_CLOEXEC, 0);
	if (fd < 0)
		return 0;

	while ((n = LINUX_SYSCALL(__NR_read, fd, buf, sizeof(buf))) > 0) {
		for (int i = 0; i < n; i++) {
			char c = buf[i];
			if (c == '\n') {
				if (!overflow) {
					line[line_len] = '\0';
					unsigned long long start = 0, stop = 0;
					char* p = line;
					if (*p != '\0') {
						while (*p >= '0' && *p <= '9') start = start * 16 + (unsigned long long)(*p++ - '0');
						while (*p >= 'a' && *p <= 'f') start = start * 16 + (unsigned long long)(*p++ - 'a' + 10);
						while (*p >= 'A' && *p <= 'F') start = start * 16 + (unsigned long long)(*p++ - 'A' + 10);
						if (*p == '-') {
							p++;
							while (*p >= '0' && *p <= '9') stop = stop * 16 + (unsigned long long)(*p++ - '0');
							while (*p >= 'a' && *p <= 'f') stop = stop * 16 + (unsigned long long)(*p++ - 'a' + 10);
							while (*p >= 'A' && *p <= 'F') stop = stop * 16 + (unsigned long long)(*p++ - 'A' + 10);
							if (stop > address && start < end) {
								unsigned long long lo = start > address ? start : address;
								unsigned long long hi = stop < end ? stop : end;
								if (hi > lo)
									mapped += hi - lo;
							}
						}
					}
				}
				line_len = 0;
				overflow = 0;
			} else if (!overflow) {
				if (line_len + 1 < sizeof(line))
					line[line_len++] = c;
				else
					overflow = 1;
			}
		}
	}
	LINUX_SYSCALL(__NR_close, fd);
	return mapped;
}

// Called from the mapping paths: the first mapping in a process has to pick
// up the limits inherited through execve even if the program never calls
// getrlimit().
static void datalimit_ensure_init(void)
{
	if (__atomic_load_n(&datalimit_ready, __ATOMIC_ACQUIRE))
		return;
	libsimple_lock_lock(&datalimit_lock);
	datalimit_init_locked();
	libsimple_lock_unlock(&datalimit_lock);
}

long datalimit_map_check(uintptr_t address, unsigned long len, int fixed)
{
	unsigned long long cur, vsize, end, existing, base;

	datalimit_ensure_init();
	if (!__atomic_load_n(&datalimit_limited, __ATOMIC_ACQUIRE))
		return 0;

	cur = __atomic_load_n(&datalimit_cur, __ATOMIC_ACQUIRE);
	if (cur == XNU_RLIM_INFINITY)
		return 0;

	vsize = datalimit_virtual_size();
	if (vsize == 0)
		return 0;

	__simple_fprintf(2, "DLDBG map_check cur=%llu vsize=%llu len=%lu fixed=%d\n", cur, vsize, len, fixed);

	// A mapping placed anywhere grows the map by len bytes; XNU fails it
	// when the resulting map size exceeds data_limit (equality is allowed).
	if (vsize <= cur && len <= cur - vsize)
		return 0;
	if (!fixed)
		return -ENOMEM;

	// A fixed mapping can replace existing mappings, which do not count
	// twice; subtract the bytes it covers.
	end = (address > UINT64_MAX - len) ? UINT64_MAX : (unsigned long long)address + len;
	existing = datalimit_mapped_bytes((unsigned long long)address, end);
	if (existing > vsize)
		existing = vsize;
	base = vsize - existing;
	if (base <= cur && len <= cur - base)
		return 0;

	return -ENOMEM;
}

int datalimit_growth_exceeded(void)
{
	unsigned long long cur, vsize;

	datalimit_ensure_init();
	if (!__atomic_load_n(&datalimit_limited, __ATOMIC_ACQUIRE))
		return 0;

	cur = __atomic_load_n(&datalimit_cur, __ATOMIC_ACQUIRE);
	if (cur == XNU_RLIM_INFINITY)
		return 0;

	vsize = datalimit_virtual_size();
	__simple_fprintf(2, "DLDBG growth cur=%llu vsize=%llu exceeded=%d\n", cur, vsize, vsize != 0 && vsize > cur);
	return vsize != 0 && vsize > cur;
}
