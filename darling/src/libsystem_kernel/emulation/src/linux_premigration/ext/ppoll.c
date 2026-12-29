#include <stddef.h>
#include <sys/errno.h>
#include <sys/poll.h>
#include <signal.h>
#include <sys/mman.h>

#include <darling/emulation/linux_premigration/ext/sys/timerfd.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/common/internal_fd.h>
#include <darling/emulation/xnu_syscall/bsd/impl/mman/mman.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>

extern long cerror(int __err);

// The kernel's timespec for ppoll (Linux's layout on the 64-bit slices).
struct ppoll_linux_timespec {
	long tv_sec;
	long tv_nsec;
};

#define LINUX_POLLNVAL 0x0020

// ppoll(2) as libkqueue's hires kevent wait needs it: wait on a pollfd array with a
// nanosecond timeout. libkqueue polls the epoll descriptor that backs a kqueue, which
// lives in Darling's internal descriptor range (the range mldr's socket bitmap and
// darling_internal_fd() place Darling's own descriptors in); a program's poll() must
// not see those numbers, so they are allowed here only as service descriptors (the
// ones libkqueue created for itself). Any other internal number is taken out of the
// kernel's list and reported POLLNVAL, like poll() does. The signal mask is not
// supported (libkqueue passes none): a non-NULL mask is EINVAL.
VISIBLE
int ppoll(struct pollfd* fds, unsigned int nfds, const struct timespec* timeout, const sigset_t* sigmask)
{
	long ret;
	int saved_stack[64];
	int* saved = saved_stack;
	void* saved_map = NULL;
	unsigned int hidden = 0;
	unsigned int i;

	if (sigmask != NULL)
	{
		cerror(EINVAL);
		return -1;
	}

	if (fds != NULL)
	{
		for (i = 0; i < nfds; i++)
		{
			if (darling_fd_is_internal(fds[i].fd) && !darling_fd_is_service(fds[i].fd))
				hidden++;
		}
	}

	if (hidden > 0)
	{
		unsigned long size = (unsigned long) nfds * sizeof(int);
		if (nfds > sizeof(saved_stack) / sizeof(saved_stack[0]))
		{
			saved_map = sys_mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
			if ((unsigned long) saved_map > -4096ul)
			{
				cerror(ENOMEM);
				return -1;
			}
			saved = saved_map;
		}
		for (i = 0; i < nfds; i++)
		{
			saved[i] = fds[i].fd;
			if (darling_fd_is_internal(fds[i].fd) && !darling_fd_is_service(fds[i].fd))
				fds[i].fd = -1;
		}
	}

	struct ppoll_linux_timespec timeout_ts;
	if (timeout != NULL)
	{
		timeout_ts.tv_sec = timeout->tv_sec;
		timeout_ts.tv_nsec = timeout->tv_nsec;
	}
	// ppoll() leaves the remaining time in the timeout; the caller's is left as it was
	ret = LINUX_SYSCALL(__NR_ppoll, fds, nfds, (timeout != NULL) ? &timeout_ts : 0, 0, 0);

	if (ret < 0)
	{
		if (hidden > 0)
		{
			for (i = 0; i < nfds; i++)
				fds[i].fd = saved[i];
			if (saved_map != NULL)
				sys_munmap(saved_map, (unsigned long) nfds * sizeof(int));
		}
		cerror(errno_linux_to_bsd(-ret));
		return -1;
	}

	if (hidden > 0)
	{
		for (i = 0; i < nfds; i++)
		{
			fds[i].fd = saved[i];
			if (darling_fd_is_internal(saved[i]) && !darling_fd_is_service(saved[i]))
			{
				fds[i].revents = LINUX_POLLNVAL;
				ret++;
			}
		}
		if (saved_map != NULL)
			sys_munmap(saved_map, (unsigned long) nfds * sizeof(int));
	}

	return (int) ret;
}
