#include <darling/emulation/xnu_syscall/bsd/helper/signal/signal_thread.h>

#include <stddef.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/conversion/dirent/getdirentries.h>
#include <darling/emulation/conversion/duct_errno.h>
#include <darling/emulation/conversion/fcntl/open.h>
#include <darling/emulation/conversion/signal/duct_signals.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>

// A thread in sigwait() has XNU's uu_sigmask replaced by
// ~(siglist | sigcantmask): only the signals in its wait set are willing to be
// taken, while Linux leaves the thread's original blocked mask in SigBlk.
// A record's tid is 0 when free, -1 while the owner is storing its mask, and
// the owner's tid once published, so readers need no lock.
#define SIGWAIT_SLOTS 64
static int sigwait_tids[SIGWAIT_SLOTS];
static unsigned int sigwait_masks[SIGWAIT_SLOTS];

void signal_thread_sigwait_enter(unsigned long long linux_set)
{
	int tid = (int)LINUX_SYSCALL0(__NR_gettid);
	int i;

	if (tid <= 0)
		return;

	for (i = 0; i < SIGWAIT_SLOTS; i++)
	{
		int expected = 0;

		if (__atomic_compare_exchange_n(&sigwait_tids[i], &expected, -1, false,
				__ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
		{
			sigwait_masks[i] = (unsigned int)linux_set;
			__atomic_store_n(&sigwait_tids[i], tid, __ATOMIC_RELEASE);
			return;
		}
	}
}

void signal_thread_sigwait_leave(void)
{
	int tid = (int)LINUX_SYSCALL0(__NR_gettid);
	int i;

	if (tid <= 0)
		return;

	for (i = 0; i < SIGWAIT_SLOTS; i++)
	{
		if (__atomic_load_n(&sigwait_tids[i], __ATOMIC_ACQUIRE) == tid)
		{
			__atomic_store_n(&sigwait_tids[i], 0, __ATOMIC_RELEASE);
			return;
		}
	}
}

void signal_thread_postfork_child(void)
{
	int i;

	for (i = 0; i < SIGWAIT_SLOTS; i++)
		__atomic_store_n(&sigwait_tids[i], 0, __ATOMIC_RELEASE);
}

static int sigwait_mask_for_tid(int tid, unsigned int* mask)
{
	int i;

	for (i = 0; i < SIGWAIT_SLOTS; i++)
	{
		if (__atomic_load_n(&sigwait_tids[i], __ATOMIC_ACQUIRE) == tid)
		{
			*mask = sigwait_masks[i];
			return 1;
		}
	}

	return 0;
}

static char* append_decimal(char* out, unsigned int value)
{
	char digits[12];
	int count = 0;

	do {
		digits[count++] = (char)('0' + (value % 10));
		value /= 10;
	} while (value != 0);
	while (count > 0)
		*out++ = digits[--count];

	return out;
}

static void build_task_dir(char* path, int pid)
{
	static const char prefix[] = "/proc/";
	static const char task[] = "/task";
	char* out = path;
	size_t i;

	for (i = 0; i < sizeof(prefix) - 1; i++)
		*out++ = prefix[i];
	out = append_decimal(out, (unsigned int)pid);
	for (i = 0; i < sizeof(task) - 1; i++)
		*out++ = task[i];
	*out = '\0';
}

static void build_task_path(char* path, int pid, int tid, const char* leaf)
{
	char* out = path;
	size_t i;

	build_task_dir(path, pid);
	while (*out != '\0')
		out++;
	*out++ = '/';
	out = append_decimal(out, (unsigned int)tid);
	*out++ = '/';
	for (i = 0; leaf[i] != '\0'; i++)
		*out++ = leaf[i];
	*out = '\0';
}

static int match_literal(const char* buf, long length, long pos, const char* literal)
{
	long i;

	for (i = 0; literal[i] != '\0'; i++)
	{
		if (pos + i >= length || buf[pos + i] != literal[i])
			return 0;
	}
	return 1;
}

static int parse_hex_after(const char* buf, long length, long start, unsigned long long* out)
{
	unsigned long long bits = 0;
	long j = start;
	int digits = 0;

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

	if (digits == 0)
		return 0;
	*out = bits;
	return 1;
}

static int parse_task_status(const char* buf, long length, char* state, unsigned long long* blocked)
{
	static const char state_key[] = "State:";
	static const char blocked_key[] = "SigBlk:";
	int have_state = 0;
	int have_blocked = 0;
	long i;

	for (i = 0; i + (long)sizeof(state_key) - 1 <= length; i++)
	{
		if (!match_literal(buf, length, i, state_key))
			continue;
		i += (long)sizeof(state_key) - 1;
		while (i < length && (buf[i] == ' ' || buf[i] == '\t'))
			i++;
		if (i < length)
		{
			*state = buf[i];
			have_state = 1;
		}
		break;
	}
	if (!have_state)
		return 0;

	for (i = 0; i + (long)sizeof(blocked_key) - 1 <= length; i++)
	{
		if (!match_literal(buf, length, i, blocked_key))
			continue;
		have_blocked = parse_hex_after(buf, length, i + (long)sizeof(blocked_key) - 1, blocked);
		break;
	}

	return have_blocked;
}

// 1: read, 0: the thread went away, -1: cannot inspect (keep Linux delivery)
static int read_task_status(int pid, int tid, char* state, unsigned long long* blocked)
{
	char path[64];
	char buf[2048];
	long fd;
	long total = 0;

	build_task_path(path, pid, tid, "status");
	fd = LINUX_SYSCALL(__NR_openat, LINUX_AT_FDCWD, path, LINUX_O_RDONLY | LINUX_O_CLOEXEC, 0);
	if (fd < 0)
	{
		if (fd == -LINUX_ENOENT || fd == -LINUX_ESRCH)
			return 0;
		return -1;
	}

	while (total < (long)sizeof(buf) - 1)
	{
		long got = LINUX_SYSCALL(__NR_read, fd, buf + total, (long)sizeof(buf) - 1 - total);

		if (got == -LINUX_EINTR)
			continue;
		if (got <= 0)
			break;
		total += got;
		buf[total] = '\0';
		if (parse_task_status(buf, total, state, blocked))
		{
			LINUX_SYSCALL1(__NR_close, fd);
			return 1;
		}
	}

	LINUX_SYSCALL1(__NR_close, fd);
	return total > 0 ? -1 : 0;
}

// For another process the sigwait set is not visible; one sleeping in
// rt_sigtimedwait() may be its sigwait() thread, so keep Linux's delivery.
static int task_in_rt_sigtimedwait(int pid, int tid)
{
	char path[64];
	char buf[128];
	long fd;
	long length;
	long number = 0;
	int digits = 0;
	const char* cursor;

	build_task_path(path, pid, tid, "syscall");
	fd = LINUX_SYSCALL(__NR_openat, LINUX_AT_FDCWD, path, LINUX_O_RDONLY | LINUX_O_CLOEXEC, 0);
	if (fd < 0)
	{
		if (fd == -LINUX_ENOENT || fd == -LINUX_ESRCH)
			return 0;
		return -1;
	}
	length = LINUX_SYSCALL(__NR_read, fd, buf, sizeof(buf) - 1);
	LINUX_SYSCALL1(__NR_close, fd);
	if (length <= 0)
		return -1;
	buf[length] = '\0';

	cursor = buf;
	while (*cursor == ' ' || *cursor == '\t')
		cursor++;
	if (*cursor == 'r' || *cursor == '-')
		return 0;
	while (*cursor >= '0' && *cursor <= '9')
	{
		number = number * 10 + (*cursor - '0');
		cursor++;
		digits++;
	}
	if (digits == 0)
		return -1;
	return number == __NR_rt_sigtimedwait ? 1 : 0;
}

static int parse_tid_name(const char* name)
{
	int value = 0;
	int digits = 0;

	while (*name >= '0' && *name <= '9')
	{
		value = value * 10 + (*name - '0');
		name++;
		digits++;
		if (digits > 9)
			return 0;
	}

	return (*name == '\0' && digits > 0) ? value : 0;
}

int signal_thread_pending_target(int pid, int linux_signum)
{
	unsigned long long bit;
	char dir_path[64];
	char dents[1024];
	long dfd;
	long length;
	int mypid;
	int min_tid = 0;
	int inspected = 0;

	if (pid <= 0 || linux_signum <= 0 || linux_signum > 32)
		return 0;
	bit = 1ull << (linux_signum - 1);
	mypid = (int)LINUX_SYSCALL0(__NR_getpid);

	// The sender itself not blocking the signal means a willing thread exists:
	// Linux's process-directed delivery already matches XNU's choice.
	if (pid == mypid)
	{
		linux_sigset_t current = 0;

		if (LINUX_SYSCALL(__NR_rt_sigprocmask, 0 /* SIG_BLOCK */, NULL, &current, sizeof(linux_sigset_t)) >= 0
				&& (current & bit) == 0)
			return 0;
	}

	build_task_dir(dir_path, pid);
	dfd = LINUX_SYSCALL(__NR_openat, LINUX_AT_FDCWD, dir_path,
			LINUX_O_RDONLY | LINUX_O_DIRECTORY | LINUX_O_CLOEXEC, 0);
	if (dfd < 0)
		return 0;

	while ((length = LINUX_SYSCALL(__NR_getdents64, dfd, dents, sizeof(dents))) > 0)
	{
		long pos = 0;

		while (pos < length)
		{
			struct linux_dirent64* de = (struct linux_dirent64*)&dents[pos];
			char state;
			unsigned long long blocked;
			int tid;
			int read_result;

			if (de->d_reclen == 0)
				break;
			pos += de->d_reclen;
			tid = parse_tid_name(de->d_name);
			if (tid <= 0)
				continue;

			read_result = read_task_status(pid, tid, &state, &blocked);
			if (read_result == 0)
				continue;
			if (read_result < 0)
			{
				LINUX_SYSCALL1(__NR_close, dfd);
				return 0;
			}
			if (state == 'Z' || state == 'X' || state == 'x')
				continue;

			inspected++;
			if (min_tid == 0 || tid < min_tid)
				min_tid = tid;

			if (pid == mypid)
			{
				unsigned int wait_mask = 0;
				int waiting = sigwait_mask_for_tid(tid, &wait_mask);

				if (waiting)
				{
					if ((wait_mask & (unsigned int)bit) != 0)
					{
						LINUX_SYSCALL1(__NR_close, dfd);
						return 0;
					}
					continue;
				}
				if ((blocked & bit) == 0)
				{
					LINUX_SYSCALL1(__NR_close, dfd);
					return 0;
				}
			}
			else
			{
				int waiting;

				if ((blocked & bit) == 0)
				{
					LINUX_SYSCALL1(__NR_close, dfd);
					return 0;
				}
				waiting = task_in_rt_sigtimedwait(pid, tid);
				if (waiting < 0)
				{
					LINUX_SYSCALL1(__NR_close, dfd);
					return 0;
				}
				if (waiting)
				{
					LINUX_SYSCALL1(__NR_close, dfd);
					return 0;
				}
			}
		}
	}
	LINUX_SYSCALL1(__NR_close, dfd);

	if (inspected == 0 || min_tid <= 0)
		return 0;
	return min_tid;
}
