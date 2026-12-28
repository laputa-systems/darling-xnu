#include <darling/emulation/xnu_syscall/bsd/impl/signal/kill.h>

#include <sys/errno.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/signal/duct_signals.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/other/mach/lkm.h>
#include <darling/emulation/linux_premigration/signal/sigexc.h>

extern int getpid(void);

long sys_kill(int pid, int signum, int posix)
{
	int ret, linux_signum;

	// If we're stopping a process we're debugging, do an emulated SIGSTOP
	// so that the tracee has a chance to talk to us before stopping.
	/*if (signum == SIGSTOP && pid > 0)
	{
		int tracer = lkm_call(NR_get_tracer, (void*)(long)pid);
		if (tracer == getpid())
		{
			linux_sigqueue(pid, SIGNAL_SIGEXC_THUPDATE, -LINUX_SIGSTOP);
			return 0;
		}
	}*/

	linux_signum = signum_bsd_to_linux(signum);
	if (signum && !linux_signum)
		return -EINVAL;

	// BSD SIGSTOP is mapped to LINUX_SIGSTKFLT above so that a debugger's attach stop
	// reaches sigexc; a regular kill(SIGSTOP), though, must be a real kernel stop:
	// Linux discards a pending kernel stop signal on SIGCONT, while a queued STKFLT is
	// delivered before SIGCONT and stops the process again right after it was continued.
	// Reproducer: qualification/repro/unix_job_control.c (job control).
	if (signum == SIGSTOP)
		linux_signum = LINUX_SIGSTOP;

	ret = LINUX_SYSCALL(__NR_kill, pid, linux_signum);
	if (ret < 0)
		ret = errno_linux_to_bsd(ret);

	return ret;
}

// Deliver SIGSTOP as LINUX_SIGSTKFLT so the target's sigexc handler reports the stop
// through darlingserver (used by ptrace attach, where the tracer consumes it).
long sys_kill_sigexc_stop(int pid)
{
	int ret = LINUX_SYSCALL(__NR_kill, pid, LINUX_SIGSTKFLT);

	if (ret < 0)
		ret = errno_linux_to_bsd(ret);

	return ret;
}
