#ifndef DARLING_XNU_SYSCALL_BSD_HELPER_MISC_DATALIMIT
#define DARLING_XNU_SYSCALL_BSD_HELPER_MISC_DATALIMIT

#include <stdint.h>

#include <darling/emulation/conversion/misc/getrlimit.h>

// The guest's RLIMIT_DATA, kept apart from the host's.
//
// XNU's setrlimit(RLIMIT_DATA) hands the new soft limit to
// vm_map_set_data_limit(), which refuses it with EINVAL when it is below the
// process's VM map size, and vm_map_enter() then fails any mapping that would
// grow the map beyond that limit (KERN_NO_SPACE: ENOMEM from mmap()).
// rlimit(2) and the Linux host have different rules (Linux checks the soft
// limit on private writable mappings, and lowering the host limit would also
// change how the host bounds this process's own mappings), so the guest's
// values live here: getrlimit answers them, setrlimit applies XNU's checks,
// the mapping paths enforce the soft limit against the guest's VM map size,
// and the host's RLIMIT_DATA is never modified.
//
// The values survive fork through this memory and execve through
// __mldr_rlimit_data, which mldr hands to the new image.

// Fills rlp with the guest's Darwin values.
long datalimit_get(struct xnu_rlimit* rlp);

// Applies Darwin's setrlimit(RLIMIT_DATA) rules to the Darwin values in rlp.
// The caller has already rejected an unknown resource and a soft limit above
// the hard one.
long datalimit_set(const struct xnu_rlimit* rlp);

// Formats "__mldr_rlimit_data=<soft>,<hard>" (Darwin values) into buf for
// execve, returning 1 when there is state to pass on and 0 otherwise.
int datalimit_exec_env(char* buf, unsigned long size);

// Reinitializes the lock after a fork's child; the forking thread may not be
// the one that held it.
void datalimit_postfork_child(void);

// Whether a mapping of len bytes at address (a fixed placement when fixed is
// non-zero, anywhere otherwise) stays within the guest's soft RLIMIT_DATA.
// Returns 0 when it does (or when there is no finite limit), -ENOMEM when it
// would grow the guest's VM map past the limit.
long datalimit_map_check(uintptr_t address, unsigned long len, int fixed);

// Whether the guest's VM map size is now above its soft RLIMIT_DATA (after a
// mapping established without a fixed address, which can race with another
// thread's mapping). 0 when within the limit or unlimited, 1 when exceeded.
int datalimit_growth_exceeded(void);

#endif // DARLING_XNU_SYSCALL_BSD_HELPER_MISC_DATALIMIT
