#ifndef _XNU_SYSCALL_BSD_HELPER_SIGNAL_PROC_TASK_TEXT_H
#define _XNU_SYSCALL_BSD_HELPER_SIGNAL_PROC_TASK_TEXT_H

#include <stddef.h>

// Parsers for the Linux procfs task files whose text decides a signal's
// owner: /proc/<pid>/task/<tid>/status and /proc/<pid>/task/<tid>/syscall.
// Linux exports no binary form of these fields, so each file has one adapter
// here that turns its text into a record; callers never scan the text.
// A field is only recognized at the start of a line with its exact key, so a
// task name (the settable "Name:" value) cannot supply one.

// The signal mask layout of the status file: 64 bits of signal numbers 1..64.
typedef unsigned long long proc_task_mask_t;

#define PROC_TASK_NS_MAX 8

enum proc_task_parse {
	PROC_TASK_PARSE_OK = 0,
	// One of the required fields is absent or malformed.
	PROC_TASK_PARSE_MALFORMED,
};

struct proc_task_status {
	// The character after "State:" ('R', 'S', 'D', 'Z', 'X', 'T', ...).
	char state;
	int has_state;
	proc_task_mask_t sig_pnd;
	int has_sig_pnd;
	proc_task_mask_t sig_blk;
	int has_sig_blk;
	// "NSpid:" ids from the procfs pid namespace down to the task's own, or
	// count 0 when the file has no NSpid line.
	int ns_pid[PROC_TASK_NS_MAX];
	int ns_pid_count;
	int ns_pid_overflow;
};

struct proc_task_syscall {
	// What the first token of the syscall file says.
	int has_number;
	long number;
	// -1 when the task is not blocked in a system call ("running" or "-1").
	int running;
};

enum proc_task_parse proc_task_status_parse(const char* buf, long length, struct proc_task_status* out);
enum proc_task_parse proc_task_syscall_parse(const char* buf, long length, struct proc_task_syscall* out);

#endif // _XNU_SYSCALL_BSD_HELPER_SIGNAL_PROC_TASK_TEXT_H
