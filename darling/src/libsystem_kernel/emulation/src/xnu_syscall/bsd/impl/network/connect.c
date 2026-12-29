#include <darling/emulation/xnu_syscall/bsd/impl/network/connect.h>

#include <sys/socket.h>
#include <sys/errno.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/common/internal_fd.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/kernel_control.h>
#include <darling/emulation/xnu_syscall/bsd/helper/network/duct.h>
#include <darling/emulation/xnu_syscall/bsd/helper/bsdthread/cancelable.h>

extern void *memcpy(void *dest, const void *src, __SIZE_TYPE__ n);
extern __SIZE_TYPE__ strlen(const char* src);
extern char* strcpy(char* dest, const char* src);
extern char *strncpy(char *dest, const char *src, __SIZE_TYPE__ n);

// Must be included after strncpy
#include <darling/emulation/linux_premigration/vchroot_expand.h>
#include <darling/emulation/common/bsdthread/per_thread_wd.h>

static long sys_connect_common(int fd, const void* name, int socklen, bool cancelable);

#include <darling/emulation/xnu_syscall/bsd/impl/network/getsockopt.h>
#include <darling/emulation/xnu_syscall/bsd/impl/network/getpeername.h>

// QUIRK: on a non-blocking stream socket whose connection attempt has
// completed, a further connect() fails with EISCONN. Linux instead reports
// success once, because it treats the call as confirming the pending attempt.
// Evidence: black-box observation on macOS 26.7.3 (tier 2): the repeated call
// returns EALREADY while the attempt is pending and EISCONN afterwards, never 0;
// connect(2) documents EISCONN for an already connected socket.
// Test: tests/src/socket_nonblocking_connect.c (check_repeat_done and the
// repeated connect right after the connect started).
static int stream_already_connected(int fd)
{
	int type = 0, typelen = sizeof(type);
	long flags = LINUX_SYSCALL(__NR_fcntl, fd, 3 /*F_GETFL*/, 0);
	char peer[128];
	int peerlen = sizeof(peer);

	if (flags < 0 || !(flags & 0x800 /*O_NONBLOCK*/))
		return 0;
	if (sys_getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &typelen) < 0 || type != SOCK_STREAM)
		return 0;
	return sys_getpeername(fd, peer, &peerlen) == 0;
}

long sys_connect(int fd, const void* name, int socklen)
{
	CANCELATION_POINT();
	return sys_connect_common(fd, name, socklen, true);
}

long sys_connect_nocancel(int fd, const void* name, int socklen)
{
	return sys_connect_common(fd, name, socklen, false);
}

// Darwin refuses a connection to a full AF_UNIX stream backlog at once with
// ECONNREFUSED; Linux sleeps in connect() until the listener drains the queue,
// which never happens when the test fills the backlog and does not accept.
// A blocking connect is therefore issued non-blocking and Linux's EAGAIN reply
// for a full backlog is reported as ECONNREFUSED, as on macOS.
// Reproducer: qualification/repro/unix_backlog.c in the campaign repository;
// frozen case xsh.suite.rust.integration.v1::integration::runtime::unix_connect_stream::unix_connect_stream_full_backlog_is_refused_at_once.
static int is_af_unix_stream(int fd, const void* name, int socklen)
{
	int type = 0, typelen = sizeof(type);

	if (name == NULL || socklen < 2 || ((const struct sockaddr*) name)->sa_family != AF_UNIX)
		return 0;
	if (sys_getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &typelen) < 0 || type != SOCK_STREAM)
		return 0;
	return 1;
}

static long sys_connect_common(int fd, const void* name, int socklen, bool cancelable)
{
	fd = darling_fd_lookup(fd);
	if (fd < 0)
		return fd;
	int ret;
	struct sockaddr_fixup* fixed;
	long saved_flags = 0;
	int unix_stream;

	if (socklen > 512)
		return -EINVAL;

	if (name && socklen >= 2 && ((const struct sockaddr *)name)->sa_family == AF_SYSTEM)
		return kernel_control_connect(fd, name, socklen);

	fixed = __builtin_alloca(sockaddr_fixup_size_from_bsd(name, socklen));
	int dir_fd;
	ret = socklen = sockaddr_fixup_from_bsd_for_call(fixed, name, socklen, &dir_fd);
	if (ret < 0)
		return ret;

	if (((const struct sockaddr*) name)->sa_family != AF_UNSPEC && stream_already_connected(fd)) {
		sockaddr_fixup_release(dir_fd);
		return -EISCONN;
	}

	unix_stream = is_af_unix_stream(fd, name, socklen);
	if (unix_stream) {
		long flags = LINUX_SYSCALL(__NR_fcntl, fd, 3 /*F_GETFL*/, 0);
		if (flags >= 0 && !(flags & 0x800 /*O_NONBLOCK*/)) {
			LINUX_SYSCALL(__NR_fcntl, fd, 4 /*F_SETFL*/, flags | 0x800 /*O_NONBLOCK*/);
			saved_flags = flags;
		}
	}

#ifdef __NR_socketcall
	ret = LINUX_SOCKETCALL_C(cancelable, LINUX_SYS_CONNECT, fd, fixed, socklen);
#else
	ret = LINUX_SYSCALL_C(cancelable, __NR_connect, fd, fixed, socklen);
#endif
	if (saved_flags != 0)
		LINUX_SYSCALL(__NR_fcntl, fd, 4 /*F_SETFL*/, saved_flags);
	sockaddr_fixup_release(dir_fd);

	if (unix_stream && ret == -LINUX_EAGAIN)
		ret = -ECONNREFUSED;
	else if (ret < 0)
		ret = errno_linux_to_bsd(ret);

	return ret;
}

#include <darling/emulation/xnu_syscall/bsd/impl/network/bind.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/writev.h>
#include <darling/emulation/xnu_syscall/bsd/impl/network/shutdown.h>
#include <darling/emulation/xnu_syscall/bsd/impl/network/getsockopt.h>

struct darling_sa_endpoints {
	unsigned int            sae_srcif;
	const struct sockaddr   *sae_srcaddr;
	socklen_t               sae_srcaddrlen;
	const struct sockaddr   *sae_dstaddr;
	socklen_t               sae_dstaddrlen;
};

long sys_connectx(int fd, const void* endpoints_arg, unsigned int associd, unsigned int flags, const void* iov, unsigned int iovcnt, void* len, void* connid)
{
	fd = darling_fd_lookup(fd);
	if (fd < 0)
		return fd;
	CANCELATION_POINT();

	if (!endpoints_arg)
		return -EINVAL;

	const struct darling_sa_endpoints* ep = (const struct darling_sa_endpoints*) endpoints_arg;
	if (!ep->sae_dstaddr || ep->sae_dstaddrlen <= 0)
		return -EINVAL;

	if (ep->sae_srcaddr && ep->sae_srcaddrlen > 0)
	{
		long bind_ret = sys_bind(fd, ep->sae_srcaddr, ep->sae_srcaddrlen);
		if (bind_ret < 0 && bind_ret != -EINVAL)
			return bind_ret;
	}

	long ret = sys_connect_nocancel(fd, ep->sae_dstaddr, ep->sae_dstaddrlen);
	if (ret < 0 && ret != -EINPROGRESS)
		return ret;

	if (iov && iovcnt > 0)
	{
		// While the connection is still being established nothing can be
		// sent yet, and the number of bytes sent is reported as 0.
		long bytes = (ret == -EINPROGRESS) ? 0 : sys_writev(fd, iov, iovcnt);
		if (len)
		{
			*((__SIZE_TYPE__*) len) = (bytes > 0) ? bytes : 0;
		}
	}
	else if (len)
	{
		*((__SIZE_TYPE__*) len) = 0;
	}

	if (connid)
	{
		*((unsigned int*) connid) = 1;
	}

	return ret;
}

long sys_disconnectx(int fd, unsigned int associd, unsigned int connid)
{
	fd = darling_fd_lookup(fd);
	if (fd < 0)
		return fd;
	int type = 0, typelen = sizeof(type);
	long ret = sys_getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &typelen);
	if (ret < 0)
		return ret;

	// A stream connection is closed gracefully (FIN), as on macOS. Linux
	// aborts it with a reset when a TCP socket is connected to AF_UNSPEC.
	if (type == SOCK_STREAM)
	{
		ret = sys_shutdown(fd, SHUT_RDWR);
		return (ret < 0) ? ret : 0;
	}

	// Other sockets drop their peer address.
	struct sockaddr sa;
	__builtin_memset(&sa, 0, sizeof(sa));
	sa.sa_family = AF_UNSPEC;
	ret = sys_connect_nocancel(fd, &sa, sizeof(sa));
	return (ret < 0) ? ret : 0;
}
