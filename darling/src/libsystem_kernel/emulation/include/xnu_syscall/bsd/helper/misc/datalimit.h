#ifndef DARLING_XNU_SYSCALL_BSD_HELPER_MISC_DATALIMIT
#define DARLING_XNU_SYSCALL_BSD_HELPER_MISC_DATALIMIT

#include <darling/emulation/conversion/misc/getrlimit.h>

long datalimit_get(struct xnu_rlimit* rlp);
long datalimit_set(const struct xnu_rlimit* rlp);

#endif // DARLING_XNU_SYSCALL_BSD_HELPER_MISC_DATALIMIT
