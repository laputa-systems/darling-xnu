// Fixture tests for the /proc/<pid>/task/<tid>/{status,syscall} text parsers
// used to pick the thread that owns a blocked process-directed signal.
//
// The parser is one adapter per proc file: the status fields ("State:",
// "SigPnd:", "SigBlk:", "NSpid:") are recognized only at a line start with
// their exact key, so a task's settable Name cannot supply them, and the
// syscall file's first token is either a syscall number, "running" or "-1".
//
// Build on any host with DARLING_INC a directory holding a `darling/emulation`
// link to darling/src/libsystem_kernel/emulation/include:
//   cc -I$DARLING_INC -o proc-task-status darling/tests/proc-task-status.c \
//       darling/src/libsystem_kernel/emulation/src/xnu_syscall/bsd/helper/signal/proc_task_text.c
// Exits 0 on success, non-zero on failure.

#include <stdio.h>
#include <string.h>

#include <darling/emulation/xnu_syscall/bsd/helper/signal/proc_task_text.h>

static int failures;

static void check_int(const char* name, long got, long want)
{
	if (got != want)
	{
		printf("FAIL: %s: got %ld, want %ld\n", name, got, want);
		failures++;
	}
}

static long text_len(const char* text) { return (long)strlen(text); }

static void test_status_fields(void)
{
	// Captured shape of /proc/<pid>/task/<tid>/status on Linux 7.x arm64.
	static const char fixture[] =
		"Name:\tpython3\n"
		"Umask:\t0022\n"
		"State:\tS (sleeping)\n"
		"Tgid:\t25759\n"
		"Pid:\t25759\n"
		"NSpid:\t25759\n"
		"SigPnd:\t0000000000000010\n"
		"ShdPnd:\t0000000000000000\n"
		"SigBlk:\t0000000000040001\n"
		"SigIgn:\t0000000000000000\n"
		"SigCgt:\t0000000000000000\n";
	struct proc_task_status status;

	check_int("normal parse", proc_task_status_parse(fixture, text_len(fixture), &status), PROC_TASK_PARSE_OK);
	check_int("normal state", status.state, PROC_TASK_STATE_SLEEPING);
	check_int("normal sig_pnd", (long)status.sig_pnd, 0x10);
	check_int("normal has_sig_pnd", status.has_sig_pnd, 1);
	check_int("normal sig_blk", (long)status.sig_blk, 0x40001);
	check_int("normal nspid count", status.ns_pid_count, 1);
	check_int("normal nspid[0]", status.ns_pid[0], 25759);
}

static void test_name_cannot_forge_fields(void)
{
	// A task name is settable and printed on the Name line. Field-like text in
	// it is not at a line start and the real State/SigBlk lines follow, so the
	// real values are the ones parsed.
	static const char fixture[] =
		"Name:\tState:\tZ (zombie) SigBlk:\t0\n"
		"Umask:\t0022\n"
		"State:\tR (running)\n"
		"SigPnd:\t0000000000000000\n"
		"NSpid:\t70\n"
		"SigBlk:\t0000000000400000\n";
	struct proc_task_status status;

	check_int("forged parse", proc_task_status_parse(fixture, text_len(fixture), &status), PROC_TASK_PARSE_OK);
	check_int("forged state", status.state, PROC_TASK_STATE_RUNNING);
	check_int("forged sig_pnd", (long)status.sig_pnd, 0);
	check_int("forged sig_blk", (long)status.sig_blk, 0x400000);
}

static void test_name_cannot_make_parse_fail(void)
{
	// Field-like text with a bad value in Name is not a field at all: an
	// unanchored scan would reject the file as malformed.
	static const char fixture[] =
		"Name:\tSigBlk:\tnothex\n"
		"Umask:\t0022\n"
		"State:\tS (sleeping)\n"
		"SigPnd:\t0000000000000000\n"
		"SigBlk:\t0000000000400000\n";
	struct proc_task_status status;

	check_int("forged malformed parse", proc_task_status_parse(fixture, text_len(fixture), &status), PROC_TASK_PARSE_OK);
	check_int("forged malformed state", status.state, PROC_TASK_STATE_SLEEPING);
	check_int("forged malformed sig_blk", (long)status.sig_blk, 0x400000);
}

static void test_name_with_newline(void)
{
	// Linux escapes a newline in the task name as the two characters \n in
	// the status file, so a newline-bearing name stays on the Name line.
	static const char fixture[] =
		"Name:\ta\\nb State:\tZ\n"
		"State:\tS (sleeping)\n"
		"NSpid:\t71\n"
		"SigBlk:\t0000000000000000\n";
	struct proc_task_status status;

	check_int("escaped newline parse", proc_task_status_parse(fixture, text_len(fixture), &status), PROC_TASK_PARSE_OK);
	check_int("escaped newline state", status.state, PROC_TASK_STATE_SLEEPING);
}

static void test_malformed_text(void)
{
	static const char bad_state_char[] =
		"Name:\tt\nState:\t? (unknown)\nSigBlk:\t0000000000000000\n";
	static const char long_mask[] =
		"Name:\tt\nState:\tS (sleeping)\nSigBlk:\t00000000000000000\n";
	static const char junk_mask[] =
		"Name:\tt\nState:\tS (sleeping)\nSigBlk:\t0000000000000000junk\n";
	static const char nspid_overflow[] =
		"Name:\tt\nState:\tS (sleeping)\nNSpid:\t2147483648\nSigBlk:\t0000000000000000\n";
	struct proc_task_status status;

	check_int("unknown state char", proc_task_status_parse(bad_state_char, text_len(bad_state_char), &status), PROC_TASK_PARSE_MALFORMED);
	check_int("17-digit mask", proc_task_status_parse(long_mask, text_len(long_mask), &status), PROC_TASK_PARSE_MALFORMED);
	check_int("junk after mask", proc_task_status_parse(junk_mask, text_len(junk_mask), &status), PROC_TASK_PARSE_MALFORMED);
	check_int("nspid int overflow", proc_task_status_parse(nspid_overflow, text_len(nspid_overflow), &status), PROC_TASK_PARSE_MALFORMED);
}

static void test_partial_fixture(void)
{
	// A line that starts with a field key but not its exact name is ignored.
	static const char fixture[] =
		"Name:\tt\n"
		"StateGroup:\tZ (zombie)\n"
		"State:\tZ (zombie)\n"
		"SigBlkExtra:\tffffffff\n"
		"SigBlk:\t0000000000000000\n";
	struct proc_task_status status;

	check_int("partial parse", proc_task_status_parse(fixture, text_len(fixture), &status), PROC_TASK_PARSE_OK);
	check_int("partial state", status.state, PROC_TASK_STATE_ZOMBIE);
	check_int("partial sig_blk", (long)status.sig_blk, 0);
}

static void test_missing_fields(void)
{
	static const char no_sigblk[] =
		"Name:\tt\nState:\tS (sleeping)\nSigPnd:\t0000000000000000\n";
	static const char no_state[] =
		"Name:\tt\nSigBlk:\t0000000000000000\n";
	static const char bad_mask[] =
		"Name:\tt\nState:\tS (sleeping)\nSigBlk:\tnothex\n";
	static const char bad_state[] =
		"Name:\tt\nState:\t\nSigBlk:\t0000000000000000\n";
	struct proc_task_status status;

	check_int("no SigBlk", proc_task_status_parse(no_sigblk, text_len(no_sigblk), &status), PROC_TASK_PARSE_MALFORMED);
	check_int("no State", proc_task_status_parse(no_state, text_len(no_state), &status), PROC_TASK_PARSE_MALFORMED);
	check_int("bad mask", proc_task_status_parse(bad_mask, text_len(bad_mask), &status), PROC_TASK_PARSE_MALFORMED);
	check_int("empty state", proc_task_status_parse(bad_state, text_len(bad_state), &status), PROC_TASK_PARSE_MALFORMED);
}

static void test_nspid(void)
{
	static const char nested[] =
		"Name:\tt\nState:\tS (sleeping)\nNSpid:\t1234\t42\nSigBlk:\t0000000000000000\n";
	static const char absent[] =
		"Name:\tt\nState:\tS (sleeping)\nSigBlk:\t0000000000000000\n";
	static const char too_many[] =
		"Name:\tt\nState:\tS (sleeping)\nNSpid:\t1\t2\t3\t4\t5\t6\t7\t8\t9\nSigBlk:\t0000000000000000\n";
	struct proc_task_status status;

	check_int("nested parse", proc_task_status_parse(nested, text_len(nested), &status), PROC_TASK_PARSE_OK);
	check_int("nested count", status.ns_pid_count, 2);
	check_int("nested outer", status.ns_pid[0], 1234);
	check_int("nested inner", status.ns_pid[1], 42);

	check_int("absent parse", proc_task_status_parse(absent, text_len(absent), &status), PROC_TASK_PARSE_OK);
	check_int("absent count", status.ns_pid_count, 0);

	check_int("overflow parse", proc_task_status_parse(too_many, text_len(too_many), &status), PROC_TASK_PARSE_OK);
	check_int("overflow count", status.ns_pid_count, 9);
	check_int("overflow flag", status.ns_pid_overflow, 1);
}

static void test_syscall_text(void)
{
	static const char blocked[] =
		"137 0xffff9e51e808 0xffff9e51e748 0x0 0x0 0x0 0x0 0xffffde11aab0 0xffffde11aa88\n";
	static const char running[] =
		"running\n";
	static const char minus_one[] =
		"-1 0x3 0xaaaaf5c7aff0 0x10000 0x0 0x0 0x0 0xffffe5cb50e0 0xffffbab98024\n";
	static const char other_call[] =
		"63 0x3 0xaaaaf5c7aff0 0x10000 0x0 0x0 0x0 0xffffe5cb50e0 0xffffbab98024\n";
	static const char garbage[] = "not-a-syscall\n";
	struct proc_task_syscall sc;

	check_int("blocked parse", proc_task_syscall_parse(blocked, text_len(blocked), &sc), PROC_TASK_PARSE_OK);
	check_int("blocked kind", sc.kind, PROC_TASK_SYSCALL_BLOCKED);
	check_int("blocked number", sc.number, 137);

	check_int("running parse", proc_task_syscall_parse(running, text_len(running), &sc), PROC_TASK_PARSE_OK);
	check_int("running kind", sc.kind, PROC_TASK_SYSCALL_NOT_BLOCKED);

	check_int("minus one parse", proc_task_syscall_parse(minus_one, text_len(minus_one), &sc), PROC_TASK_PARSE_OK);
	check_int("minus one kind", sc.kind, PROC_TASK_SYSCALL_NOT_BLOCKED);

	check_int("other parse", proc_task_syscall_parse(other_call, text_len(other_call), &sc), PROC_TASK_PARSE_OK);
	check_int("other number", sc.number, 63);

	check_int("garbage parse", proc_task_syscall_parse(garbage, text_len(garbage), &sc), PROC_TASK_PARSE_MALFORMED);
	check_int("empty parse", proc_task_syscall_parse("", 0, &sc), PROC_TASK_PARSE_MALFORMED);
	check_int("running junk", proc_task_syscall_parse("runninggarbage", 14, &sc), PROC_TASK_PARSE_MALFORMED);
	check_int("overflow parse", proc_task_syscall_parse("99999999999999999999 0x0", 22, &sc), PROC_TASK_PARSE_MALFORMED);
	check_int("int overflow parse", proc_task_syscall_parse("2147483648 0x0", 13, &sc), PROC_TASK_PARSE_MALFORMED);
	check_int("negative other parse", proc_task_syscall_parse("-2 0x0", 7, &sc), PROC_TASK_PARSE_MALFORMED);
}

static void test_tid_name(void)
{
	char tid[16];
	int value = -1;

	memset(tid, 0, sizeof(tid));
	strcpy(tid, "1234");
	check_int("tid parse", proc_task_tid_name_parse(tid, sizeof(tid), &value), PROC_TASK_PARSE_OK);
	check_int("tid value", value, 1234);

	strcpy(tid, "0");
	check_int("tid zero", proc_task_tid_name_parse(tid, sizeof(tid), &value), PROC_TASK_PARSE_MALFORMED);

	strcpy(tid, "12a4");
	check_int("tid non-digit", proc_task_tid_name_parse(tid, sizeof(tid), &value), PROC_TASK_PARSE_MALFORMED);

	strcpy(tid, "2147483648");
	check_int("tid int overflow", proc_task_tid_name_parse(tid, sizeof(tid), &value), PROC_TASK_PARSE_MALFORMED);

	// A record whose d_name fills its bytes with digits and has no NUL:
	// max_len bounds the read, so no byte past the record is inspected.
	{
		char unterminated[8];

		memset(unterminated, '1', sizeof(unterminated));
		check_int("tid unterminated", proc_task_tid_name_parse(unterminated, sizeof(unterminated), &value), PROC_TASK_PARSE_MALFORMED);
	}
}

int main(void)
{
	test_status_fields();
	test_name_cannot_forge_fields();
	test_name_cannot_make_parse_fail();
	test_name_with_newline();
	test_malformed_text();
	test_partial_fixture();
	test_missing_fields();
	test_nspid();
	test_syscall_text();
	test_tid_name();

	if (failures)
	{
		printf("%d check(s) FAILED\n", failures);
		return 1;
	}
	printf("all checks passed\n");
	return 0;
}
