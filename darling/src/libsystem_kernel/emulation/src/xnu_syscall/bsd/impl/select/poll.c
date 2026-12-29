#include <darling/emulation/xnu_syscall/bsd/impl/select/poll.h>

#include <stddef.h>
#include <sys/poll.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/stat/common.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/helper/bsdthread/cancelable.h>
#include <darling/emulation/xnu_syscall/bsd/helper/stat/linux_statfs.h>

struct ppoll_timespec {
    long    tv_sec;         /* seconds */
    long    tv_nsec;        /* nanoseconds */
};

#define LINUX_POLLERR 0x0008
#define LINUX_POLLHUP 0x0010
#define LINUX_POLLOUT 0x0004
#define LINUX_PIPEFS_MAGIC 0x50495045

static long sys_poll_common(struct pollfd* fds, unsigned int nfds, int timeout, bool cancelable);

long sys_poll(struct pollfd* fds, unsigned int nfds, int timeout)
{
	CANCELATION_POINT();
	return sys_poll_common(fds, nfds, timeout, true);
}

long sys_poll_nocancel(struct pollfd* fds, unsigned int nfds, int timeout)
{
	return sys_poll_common(fds, nfds, timeout, false);
}

// A named FIFO is an S_IFIFO inode that is not an anonymous pipe (which lives on Linux's pipefs).
static int fd_is_named_fifo(int fd)
{
	struct linux_stat lstat;
	struct linux_statfs64 sfs;

#ifdef __NR_fstat64
	if (LINUX_SYSCALL(__NR_fstat64, fd, &lstat) < 0)
#else
	if (LINUX_SYSCALL(__NR_fstat, fd, &lstat) < 0)
#endif
		return 0;
	if ((lstat.st_mode & 0170000) != 0010000)
		return 0;
	if (linux_statfs_fd(fd, &sfs) < 0)
		return 0;
	return sfs.f_type != LINUX_PIPEFS_MAGIC;
}

// Darwin's poll reports neither a hangup nor an error on a named FIFO: a reader whose last writer closed
// reports nothing (select() still reports it readable, as Linux does), and a FIFO descriptor is always
// writable, whichever end it is. Linux reports POLLHUP on the reader, POLLERR on a writer whose last
// reader closed, and never POLLOUT on the read end. Other descriptors (pipes, sockets) keep Linux's bits.
static void poll_fifo_fixup(struct pollfd* fds, unsigned int nfds)
{
	unsigned int i;

	for (i = 0; i < nfds; i++) {
		short revents = fds[i].revents;

		if (fds[i].fd < 0)
			continue;
		if ((revents & (LINUX_POLLERR | LINUX_POLLHUP)) == 0 && (fds[i].events & LINUX_POLLOUT) == 0)
			continue;
		if (!fd_is_named_fifo(fds[i].fd))
			continue;
		fds[i].revents &= ~(LINUX_POLLERR | LINUX_POLLHUP);
		if (fds[i].events & LINUX_POLLOUT)
			fds[i].revents |= LINUX_POLLOUT;
	}
}

static long sys_poll_common(struct pollfd* fds, unsigned int nfds, int timeout, bool cancelable)
{
	int ret;

	#if defined(__NR_poll)
	if (timeout <= 0)
		ret = pthread_syscall_restart(cancelable, (long) fds, nfds, timeout, 0, 0, 0, __NR_poll);
	else
	#endif
	{
		// Unlike poll(), ppoll() leaves the remaining time in its timeout, for the wait that is made again
		// after a signal the application does not see.
		struct ppoll_timespec timeout_ts = {
			.tv_sec  = timeout / 1000,
			.tv_nsec = (long)(timeout % 1000) * 1000000L
		};

		ret = pthread_syscall_restart(cancelable, (long) fds, nfds, (timeout < 0) ? 0 : (long) &timeout_ts, 0, 0, 0,
				__NR_ppoll);
	}
	if (ret < 0)
		return errno_linux_to_bsd(ret);

	// A FIFO read end becomes ready only through the fixup (POLLOUT), so the count is recomputed.
	poll_fifo_fixup(fds, nfds);
	if (fds != NULL && nfds > 0) {
		unsigned int i;

		ret = 0;
		for (i = 0; i < nfds; i++) {
			if (fds[i].revents != 0)
				ret++;
		}
	}

	return ret;
}
