#ifndef _XNU_SYSCALL_BSD_HELPER_SIGNAL_PROC_TASK_TEXT_H
#define _XNU_SYSCALL_BSD_HELPER_SIGNAL_PROC_TASK_TEXT_H

#include <stddef.h>

// Parsers for the Linux procfs task files whose text decides a signal's
// owner: /proc/<pid>/task/<tid>/status and /proc/<pid>/task/<tid>/syscall.
// Linux exports no binary form of these fields, so each file has one adapter
// here that turns its text into a record; callers never scan the text.
// A field is recognized only as its own line ("State:", not "StateGroup:"),
// and Linux escapes whitespace and newlines in the settable Name value
// (a newline prints as the two characters \n). The real fields follow the
// Name line, so a well-formed match earlier in the file is overwritten by the
// real one, and a malformed one makes the whole parse fail (the caller then
// keeps Linux delivery).

// The signal mask layout of the status file: 64 bits of signal numbers 1..64.
typedef unsigned long long proc_task_mask_t;

#define PROC_TASK_NS_MAX 8

enum proc_task_parse {
	PROC_TASK_PARSE_OK = 0,
	// A required field is absent, or text did not match the kernel format.
	PROC_TASK_PARSE_MALFORMED,
};

// The task state Linux reports in the "State:" line.
enum proc_task_state {
	PROC_TASK_STATE_RUNNING,      // R
	PROC_TASK_STATE_SLEEPING,     // S
	PROC_TASK_STATE_DISK_SLEEP,   // D
	PROC_TASK_STATE_ZOMBIE,       // Z
	PROC_TASK_STATE_STOPPED,      // T
	PROC_TASK_STATE_TRACING_STOP, // t
	PROC_TASK_STATE_DEAD,         // X or x
	PROC_TASK_STATE_WAKEKILL,     // K
	PROC_TASK_STATE_WAKING,       // W
	PROC_TASK_STATE_PARKED,       // P
	PROC_TASK_STATE_IDLE,         // I
};

struct proc_task_status {
	enum proc_task_state state;
	proc_task_mask_t sig_pnd;
	int has_sig_pnd;
	proc_task_mask_t sig_blk;
	// "NSpid:" ids from the procfs pid namespace down to the task's own, or
	// count 0 when the file has no NSpid line.
	int ns_pid[PROC_TASK_NS_MAX];
	int ns_pid_count;
	int ns_pid_overflow;
};

enum proc_task_syscall_kind {
	// The first token is the number of the system call the task is blocked in.
	PROC_TASK_SYSCALL_BLOCKED = 0,
	// "running", or "-1": the task is not blocked in a system call.
	PROC_TASK_SYSCALL_NOT_BLOCKED,
};

struct proc_task_syscall {
	enum proc_task_syscall_kind kind;
	long number; // valid only when kind == PROC_TASK_SYSCALL_BLOCKED
};

enum proc_task_parse proc_task_status_parse(const char* buf, long length, struct proc_task_status* out);
enum proc_task_parse proc_task_syscall_parse(const char* buf, long length, struct proc_task_syscall* out);

// Parses a /proc/<pid>/task directory entry name: a positive decimal tid
// NUL-terminated within `max_len` bytes of the record's d_name.
enum proc_task_parse proc_task_tid_name_parse(const char* name, unsigned short max_len, int* tid);

#endif // _XNU_SYSCALL_BSD_HELPER_SIGNAL_PROC_TASK_TEXT_H
