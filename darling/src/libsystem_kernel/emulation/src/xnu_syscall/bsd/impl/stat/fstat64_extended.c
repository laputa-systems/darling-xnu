#include <darling/emulation/xnu_syscall/bsd/impl/stat/fstat64_extended.h>

#include <darling/emulation/xnu_syscall/bsd/impl/stat/fstat.h>
#include <darling/emulation/conversion/stat/common.h>
#include <darling/emulation/common/base.h>
#include <darling/emulation/common/internal_fd.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>

long sys_fstat64_extended(int fd, darling_stat64_t* stat, void* xsec, unsigned long* xsec_size)
{
	fd = darling_fd_lookup(fd);
	if (fd < 0)
		return fd;
	if (xsec_size)
		*xsec_size = 0;
	return sys_fstat64(fd, stat);
}
