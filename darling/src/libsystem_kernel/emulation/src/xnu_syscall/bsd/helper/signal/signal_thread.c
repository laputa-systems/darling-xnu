#include <darling/emulation/xnu_syscall/bsd/helper/signal/signal_thread.h>
#include <darling/emulation/xnu_syscall/bsd/helper/signal/proc_task.h>

#include <stdbool.h>
#include <stddef.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/common/simple.h>
#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/conversion/dirent/getdirentries.h>
#include <darling/emulation/conversion/duct_errno.h>
#include <darling/emulation/conversion/fcntl/open.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>

// A thread in sigwait() has XNU's uu_sigmask replaced by
// ~(siglist | sigcantmask): only the signals in its wait set are willing to be
// taken, while Linux leaves the thread's original blocked mask in SigBlk.
// A record's tid is 0 when free, -1 while the owner is storing its mask, and
// the owner's tid once published, so readers need no lock. A full table sets
// sigwait_overflow, which keeps Linux's process delivery for the rest of the
// process's life: a thread in sigwait() that is not recorded must not be
// mistaken for one that merely blocks the signal.
#define SIGWAIT_SLOTS 64
static int sigwait_tids[SIGWAIT_SLOTS];
static linux_sigset_t sigwait_masks[SIGWAIT_SLOTS];
static int sigwait_overflow;

void signal_thread_sigwait_enter(linux_sigset_t linux_set)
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
			sigwait_masks[i] = linux_set;
			__atomic_store_n(&sigwait_tids[i], tid, __ATOMIC_RELEASE);
			return;
		}
	}

	__atomic_store_n(&sigwait_overflow, 1, __ATOMIC_RELEASE);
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
	__atomic_store_n(&sigwait_overflow, 0, __ATOMIC_RELEASE);
}

static int sigwait_mask_for_tid(int tid, linux_sigset_t* mask)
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

struct proc_file {
	char buf[4096];
	long length;
};

// Reads a file relative to `dirfd` into memory, relative to the directory
// handle so that a recycled process cannot supply the file of another task.
static enum proc_task_read read_proc_file(int dirfd, const char* name, struct proc_file* file)
{
	long fd;
	long total = 0;

	fd = LINUX_SYSCALL(__NR_openat, dirfd, name, LINUX_O_RDONLY | LINUX_O_CLOEXEC, 0);
	if (fd < 0)
	{
		if (fd == -LINUX_ENOENT || fd == -LINUX_ESRCH)
			return PROC_TASK_READ_GONE;
		return PROC_TASK_READ_UNAVAILABLE;
	}

	while (total < (long)sizeof(file->buf) - 1)
	{
		long got = LINUX_SYSCALL(__NR_read, fd, file->buf + total, (long)sizeof(file->buf) - 1 - total);

		if (got == -LINUX_EINTR)
			continue;
		if (got < 0)
		{
			LINUX_SYSCALL1(__NR_close, fd);
			return PROC_TASK_READ_UNAVAILABLE;
		}
		if (got == 0)
			break;
		total += got;
	}

	LINUX_SYSCALL1(__NR_close, fd);
	if (total == 0)
		return PROC_TASK_READ_GONE;
	file->buf[total] = '\0';
	file->length = total;
	return PROC_TASK_READ_OK;
}

enum proc_task_read proc_task_read_self_status(struct proc_task_status* out)
{
	struct proc_file file;
	enum proc_task_read read;

	read = read_proc_file(LINUX_AT_FDCWD, "/proc/thread-self/status", &file);
	if (read != PROC_TASK_READ_OK)
		return read;
	if (proc_task_status_parse(file.buf, file.length, out) != PROC_TASK_PARSE_OK)
		return PROC_TASK_READ_UNAVAILABLE;
	return PROC_TASK_READ_OK;
}

static enum proc_task_read read_task_status(int taskdir_fd, int proc_tid, struct proc_task_status* out)
{
	char name[32];
	struct proc_file file;
	enum proc_task_read read;

	__simple_snprintf(name, sizeof(name), "%d/status", proc_tid);
	read = read_proc_file(taskdir_fd, name, &file);
	if (read != PROC_TASK_READ_OK)
		return read;
	if (proc_task_status_parse(file.buf, file.length, out) != PROC_TASK_PARSE_OK)
		return PROC_TASK_READ_UNAVAILABLE;
	if (out->ns_pid_overflow)
		return PROC_TASK_READ_UNAVAILABLE;
	if (out->ns_pid_count == 0)
	{
		// A kernel without pid namespace reporting names the task by /proc.
		out->ns_pid[0] = proc_tid;
		out->ns_pid_count = 1;
	}
	return PROC_TASK_READ_OK;
}

static enum proc_task_read read_task_syscall(int taskdir_fd, int proc_tid, struct proc_task_syscall* out)
{
	char name[32];
	struct proc_file file;
	enum proc_task_read read;

	__simple_snprintf(name, sizeof(name), "%d/syscall", proc_tid);
	read = read_proc_file(taskdir_fd, name, &file);
	if (read != PROC_TASK_READ_OK)
		return read;
	if (proc_task_syscall_parse(file.buf, file.length, out) != PROC_TASK_PARSE_OK)
		return PROC_TASK_READ_UNAVAILABLE;
	return PROC_TASK_READ_OK;
}

// Parses a /proc/<pid>/task directory entry name: decimal digits, terminated
// by a NUL inside the record's d_name.
static int parse_tid_name(const char* name, unsigned short max_len, int* out)
{
	int value = 0;
	int digits = 0;

	while (digits < max_len && name[digits] != '\0')
	{
		int digit = name[digits] - '0';

		if (digit < 0 || digit > 9)
			return 0;
		if (value > (0x7fffffff - digit) / 10)
			return 0;
		value = value * 10 + digit;
		digits++;
	}

	if (digits == 0 || digits >= max_len || value <= 0)
		return 0;
	*out = value;
	return 1;
}

static int task_is_gone(enum proc_task_state state)
{
	switch (state)
	{
		case PROC_TASK_STATE_ZOMBIE:
		case PROC_TASK_STATE_DEAD:
			return 1;
		case PROC_TASK_STATE_RUNNING:
		case PROC_TASK_STATE_SLEEPING:
		case PROC_TASK_STATE_DISK_SLEEP:
		case PROC_TASK_STATE_STOPPED:
		case PROC_TASK_STATE_TRACING_STOP:
		case PROC_TASK_STATE_WAKEKILL:
		case PROC_TASK_STATE_WAKING:
		case PROC_TASK_STATE_PARKED:
		case PROC_TASK_STATE_IDLE:
			return 0;
	}
	return 1;
}

static int open_task_dir(int pid, int mypid)
{
	char name[32];

	if (pid == mypid)
		return (int)LINUX_SYSCALL(__NR_openat, LINUX_AT_FDCWD, "/proc/self/task",
				LINUX_O_RDONLY | LINUX_O_DIRECTORY | LINUX_O_CLOEXEC, 0);

	long procfd = LINUX_SYSCALL(__NR_openat, LINUX_AT_FDCWD, "/proc",
			LINUX_O_RDONLY | LINUX_O_DIRECTORY | LINUX_O_CLOEXEC, 0);

	if (procfd < 0)
		return -1;
	__simple_snprintf(name, sizeof(name), "%d/task", pid);
	long dirfd = LINUX_SYSCALL(__NR_openat, procfd, name,
			LINUX_O_RDONLY | LINUX_O_DIRECTORY | LINUX_O_CLOEXEC, 0);
	LINUX_SYSCALL1(__NR_close, (int)procfd);
	return (int)dirfd;
}

int signal_thread_pending_target(int pid, int linux_signum)
{
	linux_sigset_t bit;
	char dents[1024] __attribute__((aligned(__alignof__(struct linux_dirent64))));
	long taskdir_fd;
	int mypid;
	int self;
	int caller_ns_depth = 1;
	int min_tid = 0;
	int inspected = 0;
	int saw_leader = 0;
	int result = 0;

	if (pid <= 0 || linux_signum <= 0 || linux_signum > 32)
		return 0;
	if (__atomic_load_n(&sigwait_overflow, __ATOMIC_ACQUIRE))
		return 0;
	bit = (linux_sigset_t)1 << (linux_signum - 1);
	mypid = (int)LINUX_SYSCALL0(__NR_getpid);
	self = pid == mypid;

	// The task directory is opened with the caller's pid. When /proc belongs
	// to the caller's pid namespace its directory names are those pids; when
	// /proc is mounted from an outer namespace the open or the leader check
	// below fails and Linux's process delivery is kept.
	if (self)
	{
		linux_sigset_t current = 0;

		if (LINUX_SYSCALL(__NR_rt_sigprocmask, 0 /* SIG_BLOCK */, NULL, &current, sizeof(linux_sigset_t)) >= 0
				&& (current & bit) == 0)
			return 0;
	}
	else
	{
		struct proc_task_status self_status;

		if (proc_task_read_self_status(&self_status) != PROC_TASK_READ_OK)
			return 0;
		caller_ns_depth = self_status.ns_pid_count > 0 ? self_status.ns_pid_count : 1;
	}

	taskdir_fd = open_task_dir(pid, mypid);
	if (taskdir_fd < 0)
		return 0;

	for (;;)
	{
		long length = LINUX_SYSCALL(__NR_getdents64, taskdir_fd, dents, sizeof(dents));

		if (length == -LINUX_EINTR)
			continue;
		if (length <= 0)
		{
			// An enumeration error leaves threads uninspected; keep Linux's
			// process delivery rather than attach the signal to one thread.
			if (length < 0)
				result = 0;
			else
				result = (inspected > 0 && (self || saw_leader)) ? min_tid : 0;
			break;
		}

		for (long pos = 0; pos < length;)
		{
			long name_offset = (long)offsetof(struct linux_dirent64, d_name);
			struct linux_dirent64* de;
			unsigned short reclen;
			int proc_tid;
			int own_tid;
			struct proc_task_status status;
			enum proc_task_read read;

			if (length - pos < name_offset)
			{
				result = 0;
				goto done;
			}
			de = (struct linux_dirent64*)(dents + pos);
			reclen = de->d_reclen;
			if (reclen < name_offset + 1 || pos + (long)reclen > length
					|| reclen % __alignof__(struct linux_dirent64) != 0)
			{
				result = 0;
				goto done;
			}
			if (!parse_tid_name(de->d_name, (unsigned short)(reclen - name_offset), &proc_tid))
			{
				pos += reclen;
				continue;
			}
			pos += reclen;

			read = read_task_status(taskdir_fd, proc_tid, &status);
			if (read == PROC_TASK_READ_GONE)
				continue;
			if (read != PROC_TASK_READ_OK)
			{
				result = 0;
				goto done;
			}
			if (task_is_gone(status.state))
				continue;

			if (self)
			{
				// The last NSpid entry names the task in its own pid
				// namespace, the one gettid() and tgkill() use.
				own_tid = status.ns_pid[status.ns_pid_count - 1];
				inspected++;
				if (min_tid == 0 || own_tid < min_tid)
					min_tid = own_tid;

				linux_sigset_t wait_mask = 0;

				if (sigwait_mask_for_tid(own_tid, &wait_mask))
				{
					if ((wait_mask & bit) != 0)
					{
						result = 0;
						goto done;
					}
					continue;
				}
				if ((status.sig_blk & bit) == 0)
				{
					result = 0;
					goto done;
				}
			}
			else
			{
				struct proc_task_syscall syscall;
				enum proc_task_read syscall_read;

				if (status.ns_pid_count < caller_ns_depth)
				{
					result = 0;
					goto done;
				}
				own_tid = status.ns_pid[caller_ns_depth - 1];
				if (own_tid == pid)
					saw_leader = 1;
				inspected++;
				if (min_tid == 0 || own_tid < min_tid)
					min_tid = own_tid;

				if ((status.sig_blk & bit) == 0)
				{
					result = 0;
					goto done;
				}
				// Another process's sigwait set is not visible; a thread
				// sleeping in rt_sigtimedwait() may be waiting in sigwait(),
				// so keep Linux's delivery.
				syscall_read = read_task_syscall(taskdir_fd, proc_tid, &syscall);
				if (syscall_read != PROC_TASK_READ_OK)
				{
					if (syscall_read == PROC_TASK_READ_UNAVAILABLE)
					{
						result = 0;
						goto done;
					}
					continue;
				}
				if (syscall.kind == PROC_TASK_SYSCALL_BLOCKED && syscall.number == __NR_rt_sigtimedwait)
				{
					result = 0;
					goto done;
				}
			}
		}
	}

done:
	LINUX_SYSCALL1(__NR_close, taskdir_fd);
	return result;
}
