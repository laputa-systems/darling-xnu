#include <darling/emulation/xnu_syscall/bsd/impl/signal/sigpending.h>

#include <stddef.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/fcntl/open.h>
#include <darling/emulation/conversion/signal/duct_signals.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>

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
// thread: SigPnd of /proc/self/task/<tid>/status. The Linux answer already
// holds private|shared AND the blocked mask, so intersecting it with SigPnd
// leaves the thread's private pending signals that are blocked. When the
// thread status cannot be read, Linux's answer is kept unchanged.
static int parse_thread_pending(const char* buf, long length, linux_sigset_t* out)
{
	static const char key[] = "SigPnd:";
	long i;

	for (i = 0; i + (long)sizeof(key) - 1 <= length; i++)
	{
		long j;
		unsigned long long bits = 0;
		int digits = 0;

		if (buf[i] != 'S' || buf[i + 1] != 'i' || buf[i + 2] != 'g' || buf[i + 3] != 'P'
				|| buf[i + 4] != 'n' || buf[i + 5] != 'd' || buf[i + 6] != ':')
			continue;

		j = i + 7;
		while (j < length && (buf[j] == ' ' || buf[j] == '\t'))
			j++;
		while (j < length && digits < 16)
		{
			char c = buf[j];
			unsigned int value;

			if (c >= '0' && c <= '9')
				value = (unsigned int)(c - '0');
			else if (c >= 'a' && c <= 'f')
				value = (unsigned int)(c - 'a' + 10);
			else if (c >= 'A' && c <= 'F')
				value = (unsigned int)(c - 'A' + 10);
			else
				break;

			bits = (bits << 4) | value;
			j++;
			digits++;
		}

		if (digits > 0)
		{
			*out = (linux_sigset_t)bits;
			return 1;
		}
	}

	return 0;
}

static linux_sigset_t thread_pending_only(linux_sigset_t pending)
{
	static const char prefix[] = "/proc/self/task/";
	static const char suffix[] = "/status";
	char path[sizeof(prefix) + 24 + sizeof(suffix)] = { '\0' };
	char buf[4096];
	unsigned long long tid = (unsigned long long)LINUX_SYSCALL0(__NR_gettid);
	char digits[24];
	int digit_count = 0;
	int k;
	size_t offset = 0;
	long fd;
	long length = 0;
	linux_sigset_t thread_pending;

	for (k = 0; prefix[k] != '\0'; k++)
		path[offset++] = prefix[k];

	do {
		digits[digit_count++] = (char)('0' + (tid % 10));
		tid /= 10;
	} while (tid != 0);

	for (k = 0; k < digit_count; k++)
		path[offset++] = digits[digit_count - 1 - k];
	for (k = 0; suffix[k] != '\0'; k++)
		path[offset++] = suffix[k];
	path[offset] = '\0';

	fd = LINUX_SYSCALL(__NR_openat, LINUX_AT_FDCWD, path, LINUX_O_RDONLY | LINUX_O_CLOEXEC, 0);
	if (fd < 0)
		return pending;

	// The SigPnd line sits before the SigBlk/SigIgn/SigCgt lines, in the first
	// read of the status file; keep reading only while it has not been seen.
	while (length < (long)sizeof(buf) - 1)
	{
		long got = LINUX_SYSCALL(__NR_read, fd, buf + length, sizeof(buf) - 1 - (size_t)length);

		if (got <= 0)
			break;
		length += got;
		buf[length] = '\0';

		if (parse_thread_pending(buf, length, &thread_pending))
		{
			LINUX_SYSCALL1(__NR_close, fd);
			return pending & thread_pending;
		}
	}

	LINUX_SYSCALL1(__NR_close, fd);
	return pending;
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

		if (tid > 0 && pid > 0 && tid != pid)
			set_linux = thread_pending_only(set_linux);

		sigset_linux_to_bsd(&set_linux, set);
		ret = 0;
	}

	return ret;
}
