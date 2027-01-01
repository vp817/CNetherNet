/*
 * MIT License
 *
 * Copyright (c) 2026 vp817
 * Copyright (c) 2026 Laith98Dev
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */

#include "nn_signal.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static bool parse_type(nn_str text, NnSignalType *out)
{
	static const struct
	{
		const char *name;
		NnSignalType type;
	} types[] = {
		{ NN_SIGNAL_CONNECT_REQUEST, NN_SIGNAL_OFFER },
		{ NN_SIGNAL_CONNECT_RESPONSE, NN_SIGNAL_ANSWER },
		{ NN_SIGNAL_CANDIDATE_ADD, NN_SIGNAL_CANDIDATE },
		{ NN_SIGNAL_CONNECT_ERROR, NN_SIGNAL_ERROR }
	};
	for (size_t i = 0; i < sizeof(types) / sizeof(types[0]); ++i) {
		if (nn_str_eq(text, types[i].name)) {
			*out = types[i].type;
			return true;
		}
	}
	return false;
}

bool nn_signal_parse(nn_str text, NnSignal *out)
{
	nn_str type, rest, id;
	if (!nn_str_split(text, ' ', &type, &rest) || !nn_str_split(rest, ' ', &id, &out->data) || !parse_type(type, &out->type) || !id.len) {
		return false;
	}
	out->connection_id = 0;
	for (size_t i = 0; i < id.len; ++i) {
		if (id.buf[i] < '0' || id.buf[i] > '9') {
			return false;
		}
		uint64_t digit = (uint64_t)(id.buf[i] - '0');
		if (out->connection_id > (UINT64_MAX - digit) / 10) {
			return false;
		}
		out->connection_id = out->connection_id * 10 + digit;
	}
	return true;
}

char *nn_signal_format(const char *type, uint64_t connection_id, const char *data, size_t len)
{
	size_t cap = strlen(type) + len + 32;
	char *out = (char *)malloc(cap);
	if (out) {
		snprintf(out, cap, "%s %llu %.*s", type, (unsigned long long)connection_id, (int)len, data);
	}
	return out;
}
