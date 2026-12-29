// The guest's RLIMIT_DATA.
//
// Darwin's RLIMIT_DATA bounds only the brk() data segment; XNU does not apply
// it to mmap(). The Linux host enforces RLIMIT_DATA on private writable
// mappings (mmap MAP_PRIVATE|MAP_ANONYMOUS) since Linux 4.7, and a guest's
// allocations are host mappings, so forwarding the guest's limit would make
// mmap fail where macOS succeeds. The xsh-fuzz sandbox is one such guest: its
// worker sets RLIMIT_DATA to 1 GiB and relies on macOS not enforcing it
// ("Enforced on Linux only; the parent's footprint sampling is the bound
// everywhere"), so every few generated programs its allocator's mappings
// crossed 1 GiB of virtual data under Darling and the child aborted with
// "memory allocation failed" while its resident footprint was ~70 MB.
//
// Keep the guest's values here and answer getrlimit with them; never pass
// them to the host, whose RLIMIT_DATA stays unlimited. The value is a
// property of this image's memory and does not survive execve(), unlike
// Darwin's rlimits.

#include <darling/emulation/xnu_syscall/bsd/helper/misc/datalimit.h>

#include <libsimple/lock.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/misc/getrlimit.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>

static libsimple_lock_t datalimit_lock = LIBSIMPLE_LOCK_INITIALIZER;
static unsigned long long datalimit_cur = XNU_RLIM_INFINITY;
static unsigned long long datalimit_max = XNU_RLIM_INFINITY;

long datalimit_get(struct xnu_rlimit* rlp)
{
	libsimple_lock_lock(&datalimit_lock);
	rlp->rlim_cur = datalimit_cur;
	rlp->rlim_max = datalimit_max;
	libsimple_lock_unlock(&datalimit_lock);
	return 0;
}

long datalimit_set(const struct xnu_rlimit* rlp)
{
	struct xnu_rlimit unlimited = { LINUX_RLIM_INFINITY, LINUX_RLIM_INFINITY, { 0 } };
	long ret;

	// Make sure the host's limit does not bound this process's mappings; best
	// effort, as an externally lowered host hard limit cannot be raised.
	ret = LINUX_SYSCALL(__NR_prlimit64, 0, LINUX_RLIMIT_DATA, &unlimited, 0);
	(void) ret;

	libsimple_lock_lock(&datalimit_lock);
	datalimit_cur = rlp->rlim_cur;
	datalimit_max = rlp->rlim_max;
	libsimple_lock_unlock(&datalimit_lock);
	return 0;
}
