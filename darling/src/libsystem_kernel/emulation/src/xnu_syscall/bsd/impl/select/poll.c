#include <darling/emulation/xnu_syscall/bsd/impl/select/poll.h>

#include <stddef.h>
#include <sys/poll.h>
#include <sys/mman.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/common/internal_fd.h>
#include <darling/emulation/xnu_syscall/bsd/impl/mman/mman.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/conversion/stat/common.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/helper/bsdthread/cancelable.h>
#include <darling/emulation/xnu_syscall/bsd/helper/stat/linux_statfs.h>

struct ppoll_timespec {
    long    tv_sec;         /* seconds */
    long    tv_nsec;        /* nanoseconds */
};

#define LINUX_POLLIN 0x0001
#define LINUX_POLLOUT 0x0004
#define LINUX_POLLERR 0x0008
#define LINUX_POLLHUP 0x0010
#define LINUX_POLLNVAL 0x0020
#define LINUX_POLLRDNORM 0x0040
#define LINUX_PIPEFS_MAGIC 0x50495045
#define LINUX_FIONREAD 0x541B
#define LINUX_F_GETPIPE_SZ 1032
#define LINUX_F_GETFL 3
#define LINUX_O_ACCMODE 3
#define LINUX_O_RDONLY 0
#define LINUX_O_WRONLY 1

// Darwin's struct pollfd and Linux's have the same layout; an entry naming
// Darling's own descriptor is not the program's: it is taken out of the
// kernel's list (fd -1) and reported POLLNVAL afterwards, like any descriptor
// that is not open.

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

// Bytes buffered in a named FIFO: both ends of the FIFO report the same count (one Linux pipe).
static int fifo_buffered(int fd)
{
	int buffered = -1;

	if (LINUX_SYSCALL(__NR_ioctl, fd, LINUX_FIONREAD, &buffered) < 0)
		return -1;
	return buffered;
}

// Whether a named FIFO's shared buffer has room: its byte capacity (F_GETPIPE_SZ) exceeds what is
// buffered. Linux accounts for a pipe ring in pages, so a buffer of many tiny messages can be full
// while fewer bytes than the capacity are held; this only feeds the read end's POLLOUT, which Linux
// never reports and which cannot be observed from the buffer otherwise.
static int fifo_has_room(int fd)
{
	long capacity = LINUX_SYSCALL(__NR_fcntl, fd, LINUX_F_GETPIPE_SZ, 0);
	int buffered = fifo_buffered(fd);

	if (capacity <= 0 || buffered < 0)
		return 0;
	return buffered < capacity;
}

// Darwin's poll reports a named FIFO's readiness from its shared buffer, identically on either end:
// POLLIN while data is buffered, POLLOUT while the buffer has room, and never POLLHUP or POLLERR (a
// reader whose last writer closed reports nothing for POLLIN and select() still reports it readable;
// a write end whose readers closed is still not writable while the buffer is full). Linux reports
// POLLIN and POLLHUP on the read end, POLLOUT while the buffer has room and POLLERR on the write end,
// and each end sees only its own direction. Keep the kernel's bits for the descriptor's direction,
// clear the hangup and error bits, and add the missing direction where the Darwin oracle has it.
// Other descriptors (pipes, sockets) keep Linux's bits.
static void poll_fifo_fixup(struct pollfd* fds, unsigned int nfds)
{
	unsigned int i;

	for (i = 0; i < nfds; i++) {
		short revents = fds[i].revents;
		short events = fds[i].events;
		long flags;

		if (fds[i].fd < 0)
			continue;
		if ((revents & (LINUX_POLLERR | LINUX_POLLHUP)) == 0
				&& (events & (LINUX_POLLIN | LINUX_POLLOUT)) == 0)
			continue;
		if (!fd_is_named_fifo(fds[i].fd))
			continue;

		fds[i].revents = revents & ~(LINUX_POLLERR | LINUX_POLLHUP);
		flags = LINUX_SYSCALL(__NR_fcntl, fds[i].fd, LINUX_F_GETFL, 0);
		if (flags < 0)
			continue;
		switch (flags & LINUX_O_ACCMODE) {
		case LINUX_O_RDONLY:
			// Darwin: a named FIFO read end is writable while the shared buffer has room.
			if ((events & LINUX_POLLOUT) && !(fds[i].revents & LINUX_POLLOUT) && fifo_has_room(fds[i].fd))
				fds[i].revents |= LINUX_POLLOUT;
			break;
		case LINUX_O_WRONLY:
			// Darwin: a named FIFO write end is readable while data is buffered.
			if ((events & (LINUX_POLLIN | LINUX_POLLRDNORM)) && !(fds[i].revents & (LINUX_POLLIN | LINUX_POLLRDNORM))
					&& fifo_buffered(fds[i].fd) > 0)
				fds[i].revents |= events & (LINUX_POLLIN | LINUX_POLLRDNORM);
			break;
		default:
			// O_RDWR already sees both directions from the kernel.
			break;
		}
	}
}

static long sys_poll_common(struct pollfd* fds, unsigned int nfds, int timeout, bool cancelable)
{
	int ret;
	int saved_stack[64];
	int* saved = saved_stack;
	void* saved_map = NULL;
	unsigned int hidden = 0;
	unsigned int i;

	if (fds != NULL) {
		for (i = 0; i < nfds; i++) {
			// negative entries are the caller's ignored slots (Darwin leaves revents 0 and
			// does not count them); only Darling's internal range is hidden
			if (fds[i].fd >= DARLING_INTERNAL_FD_BASE)
				hidden++;
		}
	}

	if (hidden > 0) {
		unsigned long size = (unsigned long) nfds * sizeof(int);
		if (nfds > sizeof(saved_stack) / sizeof(saved_stack[0])) {
			saved_map = sys_mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
			if ((unsigned long) saved_map > -4096ul)
				return -ENOMEM;
			saved = saved_map;
		}
		for (i = 0; i < nfds; i++) {
			saved[i] = fds[i].fd;
			if (fds[i].fd >= DARLING_INTERNAL_FD_BASE)
				fds[i].fd = -1;
		}
	}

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
	if (ret < 0) {
		int error = errno_linux_to_bsd(ret);
		if (hidden > 0) {
			for (i = 0; i < nfds; i++)
				fds[i].fd = saved[i];
			if (saved_map != NULL)
				sys_munmap(saved_map, (unsigned long) nfds * sizeof(int));
		}
		return error;
	}

	// The FIFO fixup can add or clear bits, so the count of ready descriptors is recomputed.
	poll_fifo_fixup(fds, nfds);
	if (hidden > 0) {
		for (i = 0; i < nfds; i++) {
			fds[i].fd = saved[i];
			if (saved[i] >= DARLING_INTERNAL_FD_BASE)
				fds[i].revents = LINUX_POLLNVAL;
		}
		if (saved_map != NULL)
			sys_munmap(saved_map, (unsigned long) nfds * sizeof(int));
	}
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
