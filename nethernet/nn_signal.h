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

#pragma once

#include "nn_util.h"

#define NN_SIGNAL_CONNECT_REQUEST "CONNECTREQUEST"
#define NN_SIGNAL_CONNECT_RESPONSE "CONNECTRESPONSE"
#define NN_SIGNAL_CANDIDATE_ADD "CANDIDATEADD"
#define NN_SIGNAL_CONNECT_ERROR "CONNECTERROR"

typedef enum
{
	NN_SIGNAL_OFFER,
	NN_SIGNAL_ANSWER,
	NN_SIGNAL_CANDIDATE,
	NN_SIGNAL_ERROR
} NnSignalType;

typedef enum
{
	NN_CONNECT_ERROR_NONE = 0,
	NN_CONNECT_ERROR_CREATE_PEER = 4,
	NN_CONNECT_ERROR_CREATE_ANSWER = 11,
	NN_CONNECT_ERROR_REMOTE_DESCRIPTION = 13,
	NN_CONNECT_ERROR_IGNORED = 16,
	NN_CONNECT_ERROR_IDENTITY_NOT_ALLOWED = 37
} NnConnectError;

typedef struct
{
	NnSignalType type;
	uint64_t connection_id;
	nn_str data;
} NnSignal;

bool nn_signal_parse(nn_str text, NnSignal *out);
char *nn_signal_format(const char *type, uint64_t connection_id, const char *data, size_t len);
