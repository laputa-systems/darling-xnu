#include <darling/emulation/xnu_syscall/bsd/impl/signal/kill.h>

#include <stdbool.h>
#include <sys/errno.h>
#include <sys/signal.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/signal/duct_signals.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/other/mach/lkm.h>
#include <darling/emulation/linux_premigration/signal/sigexc.h>
#include <darling/emulation/xnu_syscall/bsd/helper/signal/signal_thread.h>

#include <darlingserver/rpc.h>

extern int getpid(void);

// darlingserver's dtape_thread_process_signal() (darlingserver duct-tape/src/thread.c)
// recognizes a signal sent by a process only when its Linux siginfo code is 0
// (SI_USER, from kill()); other codes fall through to a switch that turns
// these five signals into Mach exceptions. Darwin reports si_code 0 for every
// process-sent signal, so these keep the process kill (SI_USER) instead of
// the thread-directed tgkill (SI_TKILL). SIGSYS is not in that switch and
// takes the same path for both codes, so it may be thread-directed.
static bool signal_needs_si_user(int linux_signum)
{
	switch (linux_signum)
	{
		case LINUX_SIGSEGV:
		case LINUX_SIGBUS:
		case LINUX_SIGILL:
		case LINUX_SIGFPE:
		case LINUX_SIGTRAP:
			return true;
		default:
			return false;
	}
}

// Signals that act on the whole process when sent to it (the stop,
// continue and kill default actions) stay process-directed, as does
// LINUX_SIGSTKFLT, because Darling substitutes it for an emulated SIGSTOP.
static bool signal_is_process_wide(int linux_signum)
{
	switch (linux_signum)
	{
		case LINUX_SIGKILL:
		case LINUX_SIGSTOP:
		case LINUX_SIGSTKFLT:
		case LINUX_SIGCONT:
		case LINUX_SIGTSTP:
		case LINUX_SIGTTIN:
		case LINUX_SIGTTOU:
			return true;
		default:
			return false;
	}
}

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

	// A process whose signals are reported to a debugger has to handle a SIGSTOP itself (SIGSTKFLT). Any other is
	// stopped by the kernel, which also keeps the order: a SIGCONT that follows ends the stop. For a process group
	// the question is whether there is any such process.
	bool reported = false;
	if (signum == SIGSTOP && dserver_rpc_signals_reported(pid > 0 ? pid : 0, &reported) >= 0 && !reported)
		linux_signum = LINUX_SIGSTOP;

	// XNU picks the owning thread at send time (get_signalthread(): the first
	// willing thread, else get_signalact()'s first active thread) and keeps
	// the signal on that thread. Linux keeps a process-directed signal in the
	// shared pending set, where any thread that unblocks it can take it; send
	// to the chosen thread with tgkill() so the ownership matches XNU.
	if (pid > 0 && signum != 0 && linux_signum > 0
			&& !signal_needs_si_user(linux_signum) && !signal_is_process_wide(linux_signum))
	{
		int target = signal_thread_pending_target(pid, linux_signum);

		if (target > 0)
		{
			ret = LINUX_SYSCALL(__NR_tgkill, pid, target, linux_signum);
			if (ret == 0)
				return 0;
		}
	}

	ret = LINUX_SYSCALL(__NR_kill, pid, linux_signum);
	if (ret < 0)
		ret = errno_linux_to_bsd(ret);

	return ret;
}
