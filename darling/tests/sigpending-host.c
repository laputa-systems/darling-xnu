// Exercise the production sigpending handler: XNU's sigpending() reports the
// calling thread's own pending set (uu_siglist), so on Linux only SigPnd of
// /proc/thread-self/status is kept, on the main thread included. A shared
// pending signal (SIGCHLD queued while every thread blocks it, a process-wide
// kill) must not show up in any thread's sigpending(), while a signal Linux
// delivered to the calling thread (F4-35's tgkill to the chosen thread) is in
// its SigPnd and is reported. The Linux syscalls and the status reader are
// scripted. Build and run it with darling/tests/run-sigpending-host.sh.
#include <stdbool.h>
#include <stdio.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/signal/duct_signals.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/helper/signal/proc_task.h>
#include <darling/emulation/xnu_syscall/bsd/impl/signal/sigpending.h>

#define LINUX_SIG(sig) (1ull << ((sig) - 1))

static linux_sigset_t kernel_pending;
static long kernel_ret;
static long kernel_tid, kernel_pid;
static enum proc_task_read status_result;
static int status_has_sig_pnd;
static proc_task_mask_t status_sig_pnd;
static int syscall_count, status_count;

long linux_syscall(long a1, long a2, long a3, long a4, long a5, long a6, int nr)
{
	(void)a4; (void)a5; (void)a6;
	syscall_count++;
	switch (nr) {
	case __NR_rt_sigpending:
		if (a2 != (long)sizeof(linux_sigset_t))
			return -1;
		if (kernel_ret == 0 && a1 != 0)
			*(linux_sigset_t*)a1 = kernel_pending;
		return kernel_ret;
	case __NR_gettid:
		return kernel_tid;
	case __NR_getpid:
		return kernel_pid;
	default:
		(void)a3;
		return -1;
	}
}

enum proc_task_read proc_task_read_self_status(struct proc_task_status* out)
{
	status_count++;
	if (status_result != PROC_TASK_READ_OK)
		return status_result;
	*out = (struct proc_task_status){0};
	out->has_sig_pnd = status_has_sig_pnd;
	out->sig_pnd = status_sig_pnd;
	return PROC_TASK_READ_OK;
}

int errno_linux_to_bsd(int err)
{
	return -err;
}

void sigset_linux_to_bsd(const linux_sigset_t* mask, sigset_t* bsd)
{
	*bsd = (sigset_t)*mask;
}

static int failures;

static void check(const char* name, long ret, long want_ret, sigset_t got, sigset_t want)
{
	if (ret != want_ret || got != want) {
		printf("FAIL %s: ret %ld (want %ld), set 0x%x (want 0x%x)\n",
		       name, ret, want_ret, got, want);
		failures++;
	}
}

static void reset(long tid, long pid, linux_sigset_t pending)
{
	kernel_tid = tid;
	kernel_pid = pid;
	kernel_pending = pending;
	kernel_ret = 0;
	status_result = PROC_TASK_READ_OK;
	status_has_sig_pnd = 1;
	status_sig_pnd = 0;
	syscall_count = 0;
	status_count = 0;
}

int main(void)
{
	sigset_t set;
	long ret;

	// The main thread hides a shared-pending SIGCHLD; the SIGURG that F4-35
	// delivered to main with tgkill is in its SigPnd and is reported
	reset(4000, 4000, LINUX_SIG(17) | LINUX_SIG(23));
	status_sig_pnd = LINUX_SIG(23);
	ret = sys_sigpending(&set);
	check("main hides shared SIGCHLD", ret, 0, set, (sigset_t)LINUX_SIG(23));

	// The relay's stall: SIGCHLD shared-pending, nothing on main's SigPnd
	reset(4000, 4000, LINUX_SIG(17));
	ret = sys_sigpending(&set);
	check("main hides lone shared SIGCHLD", ret, 0, set, 0);
	if (status_count != 1)
		check("main reads status once", status_count, 1, 0, 0);

	// A delivered thread-private SIGTERM is still reported on main
	reset(4000, 4000, LINUX_SIG(15) | LINUX_SIG(17));
	status_sig_pnd = LINUX_SIG(15);
	ret = sys_sigpending(&set);
	check("main reports private SIGTERM", ret, 0, set, (sigset_t)LINUX_SIG(15));

	// The filter only intersects Linux's answer; SigPnd holds more than the
	// blocked pending set
	reset(4000, 4000, LINUX_SIG(23));
	status_sig_pnd = LINUX_SIG(23) | LINUX_SIG(15);
	ret = sys_sigpending(&set);
	check("intersects with Linux answer", ret, 0, set, (sigset_t)LINUX_SIG(23));

	// Non-main threads keep the existing filter
	reset(4001, 4000, LINUX_SIG(17) | LINUX_SIG(23));
	status_sig_pnd = LINUX_SIG(23);
	ret = sys_sigpending(&set);
	check("worker hides shared SIGCHLD", ret, 0, set, (sigset_t)LINUX_SIG(23));

	// Without a readable status, Linux's answer is kept unchanged
	reset(4000, 4000, LINUX_SIG(17) | LINUX_SIG(23));
	status_result = PROC_TASK_READ_UNAVAILABLE;
	ret = sys_sigpending(&set);
	check("unreadable status keeps Linux answer", ret, 0, set,
	      (sigset_t)(LINUX_SIG(17) | LINUX_SIG(23)));

	reset(4000, 4000, LINUX_SIG(17) | LINUX_SIG(23));
	status_result = PROC_TASK_READ_GONE;
	ret = sys_sigpending(&set);
	check("gone status keeps Linux answer", ret, 0, set,
	      (sigset_t)(LINUX_SIG(17) | LINUX_SIG(23)));

	reset(4000, 4000, LINUX_SIG(17) | LINUX_SIG(23));
	status_has_sig_pnd = 0;
	ret = sys_sigpending(&set);
	check("status without SigPnd keeps Linux answer", ret, 0, set,
	      (sigset_t)(LINUX_SIG(17) | LINUX_SIG(23)));

	// No thread id means no way to tell whose pending set Linux reported
	reset(0, 4000, LINUX_SIG(17) | LINUX_SIG(23));
	ret = sys_sigpending(&set);
	check("missing tid keeps Linux answer", ret, 0, set,
	      (sigset_t)(LINUX_SIG(17) | LINUX_SIG(23)));
	if (status_count != 0)
		check("missing tid skips status read", status_count, 0, 0, 0);

	// rt_sigpending errors are converted and leave the caller's set alone
	reset(4000, 4000, 0);
	kernel_ret = -14;
	set = (sigset_t)0xdeadbeef;
	ret = sys_sigpending(&set);
	check("rt_sigpending error", ret, 14, set, (sigset_t)0xdeadbeef);

	// No set means no syscall
	reset(4000, 4000, LINUX_SIG(17));
	ret = sys_sigpending(NULL);
	check("NULL set", ret, 0, 0, 0);
	if (syscall_count != 0)
		check("NULL set makes no syscall", syscall_count, 0, 0, 0);

	if (failures == 0)
		printf("sigpending-host: PASS\n");
	return failures != 0;
}
