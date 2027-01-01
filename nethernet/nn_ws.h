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

#include "nn_http.h"

#define NN_WS_MAX_MESSAGE (256 * 1024)

typedef struct NnWs NnWs;

typedef struct
{
	const char *url;
	const char *authorization;
	X509_STORE *ca_store;
	int timeout_ms;
	const atomic_bool *cancel;
} NnWsConfig;

typedef void (*NnWsMessageFunc)(void *arg, nn_str text);

NnWs *nn_ws_open(const NnWsConfig *config, NnHttpStatus *status);
bool nn_ws_poll(NnWs *ws, NnWsMessageFunc on_message, void *arg);
bool nn_ws_send(NnWs *ws, nn_str text);
bool nn_ws_ping(NnWs *ws);
uint64_t nn_ws_idle_ms(const NnWs *ws);
void nn_ws_close(NnWs *ws);
