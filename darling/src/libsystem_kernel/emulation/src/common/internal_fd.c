#include <darling/emulation/common/internal_fd.h>

#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>

// Service descriptors: libkqueue's own descriptors. libkqueue creates most of
// them at a low number through its ext shims and moves them into Darling's
// internal range (darling_internal_fd()), so the bit is kept over the whole
// descriptor range: 0 .. DARLING_INTERNAL_FD_BASE + DARLING_SERVICE_FD_SPAN.
// mldr keeps the Linux soft limit at 16384, so every internal descriptor is
// below DARLING_INTERNAL_FD_BASE + 16384.
// Atomic bit operations: descriptors are created and closed by any thread, and
// the lookup in the syscall paths takes no lock.
#define DARLING_SERVICE_FD_SPAN 16384
#define DARLING_SERVICE_FD_LIMIT (DARLING_INTERNAL_FD_BASE + DARLING_SERVICE_FD_SPAN)
#define SERVICE_WORD_BITS (8 * sizeof(unsigned long))

static unsigned long service_fd_bits[(DARLING_SERVICE_FD_LIMIT + SERVICE_WORD_BITS - 1) / SERVICE_WORD_BITS];

static bool service_fd_slot(int fd, size_t* index)
{
	if (fd < 0 || fd >= DARLING_SERVICE_FD_LIMIT)
		return false;
	*index = (size_t) fd;
	return true;
}

void darling_service_fd_register(int fd)
{
	size_t index;
	if (!service_fd_slot(fd, &index))
		return;
	__atomic_fetch_or(&service_fd_bits[index / SERVICE_WORD_BITS],
		1ul << (index % SERVICE_WORD_BITS), __ATOMIC_RELEASE);
}

void darling_service_fd_forget(int fd)
{
	size_t index;
	if (!service_fd_slot(fd, &index))
		return;
	__atomic_fetch_and(&service_fd_bits[index / SERVICE_WORD_BITS],
		~(1ul << (index % SERVICE_WORD_BITS)), __ATOMIC_RELEASE);
}

bool darling_fd_is_service(int fd)
{
	size_t index;
	if (!service_fd_slot(fd, &index))
		return false;
	return (__atomic_load_n(&service_fd_bits[index / SERVICE_WORD_BITS], __ATOMIC_ACQUIRE)
		& (1ul << (index % SERVICE_WORD_BITS))) != 0;
}

int darling_internal_fd(int fd)
{
	if (fd < 0)
		return fd;
	bool service = darling_fd_is_service(fd);
	long high = LINUX_SYSCALL(__NR_fcntl, fd, DARLING_LINUX_F_DUPFD_CLOEXEC, DARLING_INTERNAL_FD_BASE);
	if (high < 0)
		return fd;
	LINUX_SYSCALL(__NR_close, fd);
	darling_service_fd_forget(fd);
	if (service)
		darling_service_fd_register((int) high);
	return (int) high;
}

static bool text_starts_with(const char* text, const char* prefix)
{
	while (*prefix != '\0')
	{
		if (*text == '\0' || *text != *prefix)
			return false;
		text++;
		prefix++;
	}
	return true;
}

// Reads the target of /proc/self/fd/<fd> into out; returns its length or -1.
static int self_fd_target(int fd, char* out, unsigned int size)
{
	char path[40];
	unsigned int used = 0;
	const char prefix[] = "/proc/self/fd/";
	for (unsigned int i = 0; i < sizeof(prefix) - 1; i++)
		path[used++] = prefix[i];

	unsigned int value = (unsigned int) fd;
	char digits[12];
	unsigned int count = 0;
	do {
		digits[count++] = (char) ('0' + (value % 10));
		value /= 10;
	} while (value != 0 && count < sizeof(digits));
	while (count > 0 && used < sizeof(path) - 1)
		path[used++] = digits[--count];
	path[used] = '\0';

#if defined(__NR_readlink)
	int rv = (int) LINUX_SYSCALL(__NR_readlink, path, out, size - 1);
#else
	int rv = (int) LINUX_SYSCALL(__NR_readlinkat, -100 /* AT_FDCWD */, path, out, size - 1);
#endif
	if (rv <= 0)
		return -1;
	if ((unsigned int) rv >= size)
		return -1;
	out[rv] = '\0';
	return rv;
}

bool darling_fd_dir_lists_descriptors(int dirfd)
{
	char target[256];
	int length;

	if (darling_fd_is_internal(dirfd) || dirfd < 0)
		return false;
	length = self_fd_target(dirfd, target, sizeof(target));
	if (length < 0)
		return false;

	if (text_starts_with(target, "/proc/") && length > 3 && target[length - 3] == '/'
		&& target[length - 2] == 'f' && target[length - 1] == 'd')
		return true;
	// an /dev/fd that did not resolve into procfs
	return target[0] == '/' && target[1] == 'd' && target[2] == 'e' && target[3] == 'v'
		&& target[4] == '/' && target[5] == 'f' && target[6] == 'd' && target[7] == '\0';
}

bool darling_fd_entry_hidden(int dirfd, const char* name)
{
	unsigned long value = 0;

	if (name == NULL || name[0] < '0' || name[0] > '9')
		return false;
	for (const char* p = name; *p != '\0'; p++)
	{
		if (*p < '0' || *p > '9')
			return false;
		if (value <= 100000000ul)
			value = value * 10 + (unsigned long) (*p - '0');
	}
	if (value < DARLING_INTERNAL_FD_BASE)
		return false;
	return darling_fd_dir_lists_descriptors(dirfd);
}
