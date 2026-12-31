#!/bin/sh
# Usage: darling/tests/run-proc-task-status-host.sh
# Host fixture test for the /proc task status/syscall text parsers.
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "$here/../.." && pwd)
emulation=$root/darling/src/libsystem_kernel/emulation
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/inc/darling"
ln -s "$emulation/include" "$work/inc/darling/emulation"
"${CC:-cc}" -std=gnu99 ${CFLAGS:--O2 -g} -Wall -Wextra -Werror -I"$work/inc" \
	"$emulation/src/xnu_syscall/bsd/helper/signal/proc_task_text.c" \
	"$here/proc-task-status.c" -o "$work/test"
"$work/test"
