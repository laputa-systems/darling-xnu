#ifndef _DARLING_EMULATION_DSERVER_RPC_STATE_H_
#define _DARLING_EMULATION_DSERVER_RPC_STATE_H_

#include <stdbool.h>

// State shared between the generated RPC wrappers (dserver-rpc-defs.h) and sigexc_handler (sigexc.c).

// The flag darlingserver maintains in this process's memory (the set_signal_reporting_flag call): 1 while the
// process's signals are reported to the server (a debugger or a tracer receives them), 0 otherwise. Until the
// process registers the flag and the server answers, it is 1, so every signal takes the server path.
extern unsigned char __dserver_signals_reported;

// The depth of the calls that a signal may interrupt (the ALLOW_INTERRUPTIONS calls). The generated wrappers mark
// a thread as being inside one for the duration of the call. While it is inside one, a signal arriving ends the
// call, and only the server can process the signal and tell the call whether to return EINTR, so sigexc_handler
// takes the server path regardless of __dserver_signals_reported.
//
// The slots are indexed by the thread's RPC socket, which the wrapper passes to enter and leave; two sockets that
// share a slot only see a depth that is at least their own, which keeps the handler on the safe server path.
#define DSERVER_RPC_INTERRUPTIBLE_SLOTS 256
extern unsigned int __dserver_rpc_interruptible_depth[DSERVER_RPC_INTERRUPTIBLE_SLOTS];

// Marks the calling thread as inside an interruptible call on `socket`; returns the slot + 1 for leave, 0 if
// `socket` is not a valid RPC socket.
int __dserver_rpc_interruptible_enter(int socket);
// Ends the mark made by __dserver_rpc_interruptible_enter (`slot` is a pointer to what it returned).
void __dserver_rpc_interruptible_leave(int* slot);
// Whether the thread with `socket` is inside an interruptible call (as far as its slot records).
bool __dserver_rpc_in_interruptible_call(int socket);

#endif // _DARLING_EMULATION_DSERVER_RPC_STATE_H_
