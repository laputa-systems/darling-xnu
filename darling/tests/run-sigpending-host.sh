#!/bin/sh
# Usage: darling/tests/run-sigpending-host.sh [source-root]
# Host fixture test for the per-thread pending filter of sigpending().
# Compiles the production sigpending handler against scripted Linux syscalls
# and a scripted /proc/thread-self/status reader.
set -eu
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH='' cd -- "${1:-$here/../..}" && pwd)
emulation=$root/darling/src/libsystem_kernel/emulation
host=$(uname -s)
machine=$(uname -m)
case "$host:$machine" in
	Linux:aarch64) arch=-D__arm64__ ;;
	Linux:x86_64|Darwin:x86_64|Darwin:arm64) arch= ;;
	*) echo "sigpending-host: requires a 64-bit host" >&2; exit 2 ;;
esac
work=$(mktemp -d "${TMPDIR:-/tmp}/sigpending-host.XXXXXX")
cleanup() {
	rm -rf "$work"
}
trap 'cleanup' EXIT
trap 'cleanup; trap - INT; kill -INT "$$"' INT
trap 'cleanup; trap - TERM; kill -TERM "$$"' TERM
trap 'cleanup; trap - HUP; kill -HUP "$$"' HUP
trap 'cleanup; trap - QUIT; kill -QUIT "$$"' QUIT
mkdir -p "$work/inc/darling" "$work/stub/darling/emulation/conversion/signal"
ln -s "$emulation/include" "$work/inc/darling/emulation"
# The signal-number conversion is not under test: masks are compared in Linux
# numbering, so the fixture keeps bit positions as they are.
cat > "$work/stub/darling/emulation/conversion/signal/duct_signals.h" <<'STUB'
#ifndef LINUX_DUCT_SIGNALS_H
#define LINUX_DUCT_SIGNALS_H

typedef unsigned long long linux_sigset_t;
typedef unsigned int sigset_t;

void sigset_linux_to_bsd(const linux_sigset_t* mask, sigset_t* bsd);

#endif // LINUX_DUCT_SIGNALS_H
STUB
set -- -std=gnu11 -Wall -Wextra -Werror -I"$work/stub" -I"$work/inc"
if [ -n "$arch" ]; then
	set -- "$@" "$arch"
fi
for flag in ${CFLAGS:--O2 -g}; do
	set -- "$@" "$flag"
done
"${CC:-cc}" "$@" \
	"$emulation/src/xnu_syscall/bsd/impl/signal/sigpending.c" \
	"$here/sigpending-host.c" -o "$work/test"
"$work/test"
