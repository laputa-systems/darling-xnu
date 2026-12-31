#include <darling/emulation/xnu_syscall/bsd/impl/unistd/exit.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/linux_premigration/elfcalls_wrapper.h>
#include <darlingserver/rpc.h>

long sys_exit(int status)
{
	int ret;

	// Linux's exit(2) keeps only the low 8 bits of the status, but waitid(2) reports XNU's low 24 bits of the exit
	// status in si_status. A process exiting with more leaves the full status with darlingserver for its parent.
	if ((uint32_t)status & ~0xffu)
		dserver_rpc_set_exit_status(status);

	native_exit(status);

	ret = LINUX_SYSCALL1(__NR_exit_group, status);
	if (ret < 0)
		ret = errno_linux_to_bsd(ret);

	return ret;
}
