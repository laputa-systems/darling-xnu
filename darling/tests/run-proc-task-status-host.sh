#!/bin/sh
# Usage: darling/tests/run-proc-task-status-host.sh
# Host fixture test for the /proc task status/syscall text parsers.
set -eu
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH='' cd -- "$here/../.." && pwd)
emulation=$root/darling/src/libsystem_kernel/emulation
work=$(mktemp -d "${TMPDIR:-/tmp}/proc-task-status.XXXXXX")
cleanup() {
	rm -rf "$work"
}
trap 'cleanup' EXIT
trap 'cleanup; trap - INT; kill -INT "$$"' INT
trap 'cleanup; trap - TERM; kill -TERM "$$"' TERM
trap 'cleanup; trap - HUP; kill -HUP "$$"' HUP
trap 'cleanup; trap - QUIT; kill -QUIT "$$"' QUIT
mkdir -p "$work/inc/darling"
ln -s "$emulation/include" "$work/inc/darling/emulation"
set -- -std=gnu99 -Wall -Wextra -Werror -I"$work/inc"
for flag in ${CFLAGS:--O2 -g}; do
	set -- "$@" "$flag"
done
"${CC:-cc}" "$@" \
	"$emulation/src/xnu_syscall/bsd/helper/signal/proc_task_text.c" \
	"$here/proc-task-status.c" -o "$work/test"
"$work/test"
