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

#include "nn_peer.h"
#include "nn_util.h"
#include <openssl/x509.h>

typedef struct NnSignaling NnSignaling;

typedef struct
{
	const char *player_id;
	const char *network_id;
	nn_str signal;
	const char **ice_servers;
	int ice_server_count;
} NnSignalingMessage;

typedef void (*NnSignalingFunc)(void *arg, const NnSignalingMessage *message);

NnSignaling *nn_signaling_open(const NetherNetSignalingConfig *config, X509_STORE *ca_store, NnSignalingFunc on_signal, void *arg);
void nn_signaling_close(NnSignaling *s);
NetherNetSignalingStatus nn_signaling_get_status(const NnSignaling *s);
bool nn_signaling_send(NnSignaling *s, const char *player_id, const char *signal);
