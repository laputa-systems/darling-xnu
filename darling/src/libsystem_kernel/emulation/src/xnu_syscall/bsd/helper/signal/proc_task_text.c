#include <darling/emulation/xnu_syscall/bsd/helper/signal/proc_task_text.h>

#define PROC_TASK_INT_MAX 0x7fffffffL

// Whether the literal key ends at line start `pos` and is followed by ':'.
static int match_field_at(const char* buf, long length, long pos, const char* key)
{
	long i;

	if (pos > 0 && buf[pos - 1] != '\n')
		return 0;
	for (i = 0; key[i] != '\0'; i++)
	{
		if (pos + i >= length || buf[pos + i] != key[i])
			return 0;
	}
	return pos + i < length && buf[pos + i] == ':';
}

static int is_line_break(char c)
{
	return c == '\n' || c == '\r';
}

static int is_field_value_end(const char* buf, long length, long pos)
{
	return pos >= length || buf[pos] == ' ' || buf[pos] == '\t' || is_line_break(buf[pos]);
}

// Parses a decimal number that must fit in an int. Returns 1 on success and
// advances `end` to the first character after the digits.
static int parse_int_value(const char* buf, long length, long start, int* out, long* end)
{
	long j = start;
	int value = 0;
	int digits = 0;

	while (j < length && buf[j] >= '0' && buf[j] <= '9')
	{
		int digit = buf[j] - '0';

		if (value > (PROC_TASK_INT_MAX - digit) / 10)
			return 0;
		value = value * 10 + digit;
		j++;
		digits++;
	}

	if (digits == 0)
		return 0;
	if (end != NULL)
		*end = j;
	*out = value;
	return 1;
}

// Parses a hex signal mask after `start`. The mask must hold at most 16 hex
// digits and end at a field or line boundary.
static int parse_mask_value(const char* buf, long length, long start, proc_task_mask_t* out)
{
	proc_task_mask_t bits = 0;
	long j = start;
	int digits = 0;

	while (j < length && (buf[j] == ' ' || buf[j] == '\t'))
		j++;
	while (j < length && digits < 16)
	{
		char c = buf[j];
		unsigned int value;

		if (c >= '0' && c <= '9')
			value = (unsigned int)(c - '0');
		else if (c >= 'a' && c <= 'f')
			value = (unsigned int)(c - 'a' + 10);
		else if (c >= 'A' && c <= 'F')
			value = (unsigned int)(c - 'A' + 10);
		else
			break;

		bits = (bits << 4) | value;
		j++;
		digits++;
	}

	if (digits == 0 || !is_field_value_end(buf, length, j))
		return 0;
	*out = bits;
	return 1;
}

static int parse_nspid_line(const char* buf, long length, long start, struct proc_task_status* out)
{
	long j = start;
	int count = 0;

	while (j < length && !is_line_break(buf[j]))
	{
		int value;
		long end;

		if (buf[j] != ' ' && buf[j] != '\t')
			return 0;
		while (j < length && (buf[j] == ' ' || buf[j] == '\t'))
			j++;
		if (j >= length || is_line_break(buf[j]))
			break;
		if (!parse_int_value(buf, length, j, &value, &end))
			return 0;
		if (value <= 0)
			return 0;
		j = end;
		if (!is_field_value_end(buf, length, j))
			return 0;
		if (count < PROC_TASK_NS_MAX)
			out->ns_pid[count] = value;
		else
			out->ns_pid_overflow = 1;
		count++;
	}

	out->ns_pid_count = count;
	return count > 0;
}

static int state_from_char(char c, enum proc_task_state* out)
{
	switch (c)
	{
		case 'R': *out = PROC_TASK_STATE_RUNNING; return 1;
		case 'S': *out = PROC_TASK_STATE_SLEEPING; return 1;
		case 'D': *out = PROC_TASK_STATE_DISK_SLEEP; return 1;
		case 'Z': *out = PROC_TASK_STATE_ZOMBIE; return 1;
		case 'T': *out = PROC_TASK_STATE_STOPPED; return 1;
		case 't': *out = PROC_TASK_STATE_TRACING_STOP; return 1;
		case 'X':
		case 'x': *out = PROC_TASK_STATE_DEAD; return 1;
		case 'K': *out = PROC_TASK_STATE_WAKEKILL; return 1;
		case 'W': *out = PROC_TASK_STATE_WAKING; return 1;
		case 'P': *out = PROC_TASK_STATE_PARKED; return 1;
		case 'I': *out = PROC_TASK_STATE_IDLE; return 1;
		default: return 0;
	}
}

enum proc_task_parse proc_task_status_parse(const char* buf, long length, struct proc_task_status* out)
{
	static const char state_key[] = "State";
	static const char sigpnd_key[] = "SigPnd";
	static const char sigblk_key[] = "SigBlk";
	static const char nspid_key[] = "NSpid";
	int has_state = 0;
	int has_sig_blk = 0;
	long i;

	out->sig_pnd = 0;
	out->has_sig_pnd = 0;
	out->sig_blk = 0;
	out->ns_pid_count = 0;
	out->ns_pid_overflow = 0;

	for (i = 0; i < length; i++)
	{
		if (i > 0 && buf[i - 1] != '\n')
			continue;

		if (match_field_at(buf, length, i, state_key))
		{
			long value_start = i + (long)sizeof(state_key);

			while (value_start < length && (buf[value_start] == ' ' || buf[value_start] == '\t'))
				value_start++;
			if (value_start >= length || !state_from_char(buf[value_start], &out->state))
				return PROC_TASK_PARSE_MALFORMED;
			has_state = 1;
			i = value_start;
		}
		else if (match_field_at(buf, length, i, sigpnd_key))
		{
			if (!parse_mask_value(buf, length, i + (long)sizeof(sigpnd_key), &out->sig_pnd))
				return PROC_TASK_PARSE_MALFORMED;
			out->has_sig_pnd = 1;
		}
		else if (match_field_at(buf, length, i, sigblk_key))
		{
			if (!parse_mask_value(buf, length, i + (long)sizeof(sigblk_key), &out->sig_blk))
				return PROC_TASK_PARSE_MALFORMED;
			has_sig_blk = 1;
		}
		else if (match_field_at(buf, length, i, nspid_key))
		{
			if (!parse_nspid_line(buf, length, i + (long)sizeof(nspid_key), out))
				return PROC_TASK_PARSE_MALFORMED;
		}
	}

	if (!has_state || !has_sig_blk)
		return PROC_TASK_PARSE_MALFORMED;
	return PROC_TASK_PARSE_OK;
}

static int match_word(const char* buf, long length, long pos, const char* word)
{
	long i;

	for (i = 0; word[i] != '\0'; i++)
	{
		if (pos + i >= length || buf[pos + i] != word[i])
			return 0;
	}
	return is_field_value_end(buf, length, pos + i);
}

enum proc_task_parse proc_task_syscall_parse(const char* buf, long length, struct proc_task_syscall* out)
{
	long i = 0;
	int negative = 0;
	int value = 0;
	long end;
	int digits = 0;

	while (i < length && (buf[i] == ' ' || buf[i] == '\t'))
		i++;
	if (match_word(buf, length, i, "running"))
	{
		out->kind = PROC_TASK_SYSCALL_NOT_BLOCKED;
		out->number = -1;
		return PROC_TASK_PARSE_OK;
	}
	if (i < length && buf[i] == '-')
	{
		negative = 1;
		i++;
	}
	while (i < length && buf[i] >= '0' && buf[i] <= '9')
	{
		digits++;
		i++;
	}
	if (digits == 0 || !is_field_value_end(buf, length, i))
		return PROC_TASK_PARSE_MALFORMED;
	if (!parse_int_value(buf, length, i - digits, &value, &end))
		return PROC_TASK_PARSE_MALFORMED;
	if (end != i)
		return PROC_TASK_PARSE_MALFORMED;
	if (negative)
	{
		if (value != 1)
			return PROC_TASK_PARSE_MALFORMED;
		out->kind = PROC_TASK_SYSCALL_NOT_BLOCKED;
		out->number = -1;
		return PROC_TASK_PARSE_OK;
	}
	out->kind = PROC_TASK_SYSCALL_BLOCKED;
	out->number = value;
	return PROC_TASK_PARSE_OK;
}

enum proc_task_parse proc_task_tid_name_parse(const char* name, unsigned short max_len, int* tid)
{
	int value = 0;
	int digits = 0;

	while (digits < max_len && name[digits] != '\0')
	{
		int digit = name[digits] - '0';

		if (digit < 0 || digit > 9)
			return PROC_TASK_PARSE_MALFORMED;
		if (value > (PROC_TASK_INT_MAX - digit) / 10)
			return PROC_TASK_PARSE_MALFORMED;
		value = value * 10 + digit;
		digits++;
	}

	if (digits == 0 || digits >= max_len || value <= 0)
		return PROC_TASK_PARSE_MALFORMED;
	*tid = value;
	return PROC_TASK_PARSE_OK;
}
