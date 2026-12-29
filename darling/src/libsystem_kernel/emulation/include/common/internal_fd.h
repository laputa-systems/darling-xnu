#ifndef DARLING_EMULATION_COMMON_INTERNAL_FD_H
#define DARLING_EMULATION_COMMON_INTERNAL_FD_H

#include <stdbool.h>
#include <errno.h>
#include <darling/emulation/common/base.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/conversion/misc/getrlimit.h>
#include <elfcalls.h>

// The program's descriptor space and Darling's own descriptors.
//
// A macOS program's descriptors are the numbers 0 .. DARLING_OPEN_MAX - 1
// (OPEN_MAX, 10240). Darling keeps its own descriptors out of that space: the
// darlingserver RPC socket of every thread, the process lifetime watch, the
// path-resolution prefix, the mount table, the pagemap and libkqueue's backing
// descriptors live at DARLING_INTERNAL_FD_BASE (10240) and above, in the range
// mldr raises the Linux RLIMIT_NOFILE to (see mldr's socket_bitmap).
//
// A descriptor number a syscall receives from the program can therefore only
// be one below the base; the rest are not descriptors the program has. A
// descriptor a syscall creates belongs to the program only below the base and
// below its soft limit; one that lands in the internal range is closed again
// and reported as EMFILE. The directory and path listings of descriptors
// (/dev/fd, /proc/<pid>/fd, process descriptor listings) hide the internal
// range, so internal descriptors never appear in the program's namespace.
_Static_assert(DARWIN_OPEN_MAX == DARLING_INTERNAL_FD_BASE,
	"the program's descriptor space ends where Darling's internal range begins");
_Static_assert(DARLING_OPEN_MAX == DARLING_INTERNAL_FD_BASE,
	"elfcalls.h and getrlimit.h must agree on OPEN_MAX");

#define DARLING_LINUX_F_DUPFD_CLOEXEC 1030

// A descriptor argument a syscall received from the program: the number
// itself when it is one of the program's descriptors, EBADF otherwise
// (negative numbers included; callers that accept AT_FDCWD convert it first).
static inline int darling_fd_lookup(int fd)
{
	return ((unsigned int) fd < DARLING_INTERNAL_FD_BASE) ? fd : -EBADF;
}

// Whether fd is one of Darling's descriptors. Never true for a program's.
static inline bool darling_fd_is_internal(int fd)
{
	return fd >= DARLING_INTERNAL_FD_BASE;
}

// Moves `fd` into the internal range and returns the new number. A negative `fd`
// is returned as it is, and a descriptor that cannot be moved (the process limit
// is below the range) stays where it is. A descriptor registered as a service
// descriptor stays registered under its new number.
int darling_internal_fd(int fd);

// Service descriptors: the descriptors libkqueue creates for itself (the
// eventfds, timerfds, signalfds and inotify instances that back knotes, the
// descriptors it duplicates to watch, its epoll descriptors, and the
// dserver kqchan sockets of EVFILT_PROC/EVFILT_MACHPORT). libkqueue is Darwin
// code inside the process and reaches its descriptors through the C library
// (fcntl close-on-exec and non-blocking, read/write on eventfds and inotify,
// send/recv on kqchan sockets, kevent on the kqueue of libdispatch), so those
// calls must keep working. Every other operation on them, and every operation
// on any other internal descriptor, is refused as for any internal number.
// Registration is done by the ext layer that creates or duplicates libkqueue's
// descriptors; the bit moves with darling_internal_fd() and is cleared when the
// descriptor is closed through close_internal().
void darling_service_fd_register(int fd);
void darling_service_fd_forget(int fd);
bool darling_fd_is_service(int fd);

// A descriptor argument of a call libkqueue's code makes on its own service
// descriptors through the C library (read, write, recv, send and the fcntl
// flags above): like darling_fd_lookup, but an internal service descriptor is
// accepted as it is. Anything else in the internal range is still EBADF.
static inline int darling_fd_service_lookup(int fd)
{
	if ((unsigned int) fd < DARLING_INTERNAL_FD_BASE || darling_fd_is_service(fd))
		return fd;
	return -EBADF;
}

// Whether an entry named `name` of the directory `dirfd` is an internal
// descriptor of an fd listing directory and must not be reported to the
// program. Numeric names elsewhere (ordinary files) are never hidden.
bool darling_fd_entry_hidden(int dirfd, const char* name);

// Whether dirfd is an fd listing directory (/proc/<pid>/fd, .../task/<tid>/fd
// or /dev/fd).
bool darling_fd_dir_lists_descriptors(int dirfd);

#endif // DARLING_EMULATION_COMMON_INTERNAL_FD_H
