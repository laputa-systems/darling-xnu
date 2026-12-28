#ifndef LINUX_KILL_H
#define LINUX_KILL_H

long sys_kill(int pid, int signum, int posix);
long sys_kill_sigexc_stop(int pid);

#endif // LINUX_KILL_H
