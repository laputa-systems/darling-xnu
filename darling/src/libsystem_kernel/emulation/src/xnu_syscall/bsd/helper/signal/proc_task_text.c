#include <darling/emulation/xnu_syscall/bsd/helper/signal/proc_task_text.h>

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

// Parses a hex signal mask after `start` on the line, advancing the line
// cursor past its digits. Returns 1 when at least one hex digit was read.
static int parse_mask_value(const char* buf, long length, long start, proc_task_mask_t* out, long* end)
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

	if (end != NULL)
		*end = j;
	if (digits == 0)
		return 0;
	*out = bits;
	return 1;
}

static int parse_nspid_line(const char* buf, long length, long start, struct proc_task_status* out)
{
	long j = start;
	int count = 0;

	while (j < length && buf[j] != '\n')
	{
		int value = 0;
		int digits = 0;

		if (buf[j] != ' ' && buf[j] != '\t')
			return 0;
		while (j < length && (buf[j] == ' ' || buf[j] == '\t'))
			j++;
		if (j >= length || buf[j] == '\n')
			break;
		while (j < length && buf[j] >= '0' && buf[j] <= '9')
		{
			if (value > 0x7fffffff / 10)
				return 0;
			value = value * 10 + (buf[j] - '0');
			j++;
			digits++;
		}
		if (digits == 0 || value <= 0)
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

enum proc_task_parse proc_task_status_parse(const char* buf, long length, struct proc_task_status* out)
{
	static const char state_key[] = "State";
	static const char sigpnd_key[] = "SigPnd";
	static const char sigblk_key[] = "SigBlk";
	static const char nspid_key[] = "NSpid";
	long i;

	out->state = 0;
	out->has_state = 0;
	out->sig_pnd = 0;
	out->has_sig_pnd = 0;
	out->sig_blk = 0;
	out->has_sig_blk = 0;
	out->ns_pid_count = 0;
	out->ns_pid_overflow = 0;

	for (i = 0; i < length; i++)
	{
		long value_start = i;
		long end;

		if (i > 0 && buf[i - 1] != '\n')
			continue;

		if (match_field_at(buf, length, i, state_key))
		{
			value_start += (long)sizeof(state_key);
			while (value_start < length && (buf[value_start] == ' ' || buf[value_start] == '\t'))
				value_start++;
			if (value_start >= length || buf[value_start] == '\n')
				return PROC_TASK_PARSE_MALFORMED;
			out->state = buf[value_start];
			out->has_state = 1;
			i = value_start;
		}
		else if (match_field_at(buf, length, i, sigpnd_key))
		{
			if (!parse_mask_value(buf, length, i + (long)sizeof(sigpnd_key), &out->sig_pnd, &end))
				return PROC_TASK_PARSE_MALFORMED;
			out->has_sig_pnd = 1;
			i = end;
		}
		else if (match_field_at(buf, length, i, sigblk_key))
		{
			if (!parse_mask_value(buf, length, i + (long)sizeof(sigblk_key), &out->sig_blk, &end))
				return PROC_TASK_PARSE_MALFORMED;
			out->has_sig_blk = 1;
			i = end;
		}
		else if (match_field_at(buf, length, i, nspid_key))
		{
			if (!parse_nspid_line(buf, length, i + (long)sizeof(nspid_key), out))
				return PROC_TASK_PARSE_MALFORMED;
		}
	}

	if (!out->has_state || !out->has_sig_blk)
		return PROC_TASK_PARSE_MALFORMED;
	return PROC_TASK_PARSE_OK;
}

enum proc_task_parse proc_task_syscall_parse(const char* buf, long length, struct proc_task_syscall* out)
{
	long i = 0;
	int negative = 0;
	long number = 0;
	int digits = 0;

	out->has_number = 0;
	out->number = -1;
	out->running = 0;

	while (i < length && (buf[i] == ' ' || buf[i] == '\t'))
		i++;
	if (i + 7 <= length && buf[i] == 'r' && buf[i+1] == 'u' && buf[i+2] == 'n'
			&& buf[i+3] == 'n' && buf[i+4] == 'i' && buf[i+5] == 'n'
			&& buf[i+6] == 'g')
	{
		out->running = 1;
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
		number = number * 10 + (buf[i] - '0');
		i++;
		digits++;
	}
	if (digits == 0)
		return PROC_TASK_PARSE_MALFORMED;
	if (negative && number == 1)
	{
		out->running = 1;
		out->number = -1;
		return PROC_TASK_PARSE_OK;
	}
	if (negative)
		return PROC_TASK_PARSE_MALFORMED;
	if (i < length && buf[i] != ' ' && buf[i] != '\t' && buf[i] != '\n')
		return PROC_TASK_PARSE_MALFORMED;
	out->has_number = 1;
	out->number = number;
	return PROC_TASK_PARSE_OK;
}
