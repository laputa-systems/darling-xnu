#include <darling/emulation/xnu_syscall/bsd/impl/signal/sigpending.h>

#include <stddef.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/signal/duct_signals.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/helper/signal/proc_task.h>

// XNU's sigpending returns the calling thread's pending set (ut->uu_siglist):
// a process-directed signal that no thread unblocks is pending on the main
// thread, not on every thread that blocks it. Linux reports the shared pending
// set to any thread blocking the signal, so another thread can observe with
// sigpending a signal that a different thread is about to take, and then wait
// for a second one forever in sigwait (e.g. xsh's signal relay threads block
// every signal and relay what sigpending reports while the runner's other
// threads take the shared SIGCHLD first).
//
// On a thread other than the main one, keep only the signals pending on this
// thread: SigPnd of the calling thread's status file, read through
// /proc/thread-self. The Linux answer already holds private|shared AND the
// blocked mask, so intersecting it with SigPnd leaves the thread's private
// pending signals that are blocked. When the thread status cannot be read,
// Linux's answer is kept unchanged.
static int thread_pending_only(linux_sigset_t pending, linux_sigset_t* out)
{
	struct proc_task_status status;

	if (proc_task_read_self_status(&status) != PROC_TASK_READ_OK || !status.has_sig_pnd)
		return 0;
	*out = pending & (linux_sigset_t)status.sig_pnd;
	return 1;
}

long sys_sigpending(sigset_t* set)
{
	linux_sigset_t set_linux;
	int ret;

	// sigpending(2) reports no errors: XNU stores the set only when one is given
	if (set == NULL)
		return 0;

	ret = LINUX_SYSCALL(__NR_rt_sigpending, &set_linux, sizeof(linux_sigset_t));

	if (ret < 0)
	{
		ret = errno_linux_to_bsd(ret);
	}
	else
	{
		long tid = LINUX_SYSCALL0(__NR_gettid);
		long pid = LINUX_SYSCALL0(__NR_getpid);
		linux_sigset_t pending;

		if (tid > 0 && pid > 0 && tid != pid && thread_pending_only(set_linux, &pending))
			set_linux = pending;

		sigset_linux_to_bsd(&set_linux, set);
		ret = 0;
	}

	return ret;
}
