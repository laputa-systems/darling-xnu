#ifndef _XNU_SYSCALL_BSD_HELPER_SIGNAL_SIGNAL_THREAD_H
#define _XNU_SYSCALL_BSD_HELPER_SIGNAL_SIGNAL_THREAD_H

#include <darling/emulation/conversion/signal/duct_signals.h>

// XNU get_signalthread() picks a thread for a process-directed signal at send
// time: the first thread that does not block it (or waits for it in sigwait()),
// and otherwise get_signalact()'s first active thread. A Linux process-directed
// signal that every thread blocks instead waits in the shared pending set and
// the first thread to unblock it takes it. These helpers let kill() attach an
// all-blocked signal to the thread XNU would pick.

// Records the calling thread as waiting in sigwait() for the Linux signal set,
// until signal_thread_sigwait_leave() is called.
void signal_thread_sigwait_enter(linux_sigset_t linux_set);
void signal_thread_sigwait_leave(void);

// Returns the tid, in the caller's pid namespace, that owns a process-directed
// signal sent with kill(): the first thread that does not block linux_signum
// (or is recorded waiting for it in sigwait()), and otherwise the first
// active thread -- XNU's get_signalthread() and its get_signalact() fallback.
// The signal is then sent to that thread with tgkill() so it stays there as
// on XNU. Returns 0 when the threads cannot be inspected (the caller keeps
// Linux's process-directed kill()).
int signal_thread_pending_target(int pid, int linux_signum);

// Clears sigwait records inherited from the parent after fork() in the child.
void signal_thread_postfork_child(void);

#endif // _XNU_SYSCALL_BSD_HELPER_SIGNAL_SIGNAL_THREAD_H
