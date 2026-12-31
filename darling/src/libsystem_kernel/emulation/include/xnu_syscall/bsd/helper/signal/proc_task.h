#ifndef _XNU_SYSCALL_BSD_HELPER_SIGNAL_PROC_TASK_H
#define _XNU_SYSCALL_BSD_HELPER_SIGNAL_PROC_TASK_H

#include <darling/emulation/xnu_syscall/bsd/helper/signal/proc_task_text.h>

// Where reading a Linux procfs task file can end.
enum proc_task_read {
	// The file was read and its text parsed.
	PROC_TASK_READ_OK = 0,
	// The task no longer exists (the open or read reported ENOENT or ESRCH).
	PROC_TASK_READ_GONE,
	// The file could not be read or its text did not match the format.
	PROC_TASK_READ_UNAVAILABLE,
};

// Reads the calling thread's /proc/thread-self/status. /proc/thread-self
// names the calling thread in the procfs pid namespace regardless of which
// pid namespace it is mounted for.
enum proc_task_read proc_task_read_self_status(struct proc_task_status* out);

#endif // _XNU_SYSCALL_BSD_HELPER_SIGNAL_PROC_TASK_H
