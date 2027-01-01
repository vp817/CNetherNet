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

#define NN_LAN_VERSION 1
#define NN_LAN_MAX_PACKET 65507
#define NN_LAN_MAX_SIGNAL (32 * 1024)

typedef enum
{
	NN_LAN_REQUEST,
	NN_LAN_RESPONSE,
	NN_LAN_MESSAGE,
	NN_LAN_RELIABLE,
	NN_LAN_ACKNOWLEDGEMENT
} NnLanPacketId;

typedef struct
{
	uint64_t id;
	uint64_t version;
	nn_addr addr;
} NnLanPeer;

typedef struct
{
	const char *name;
	const char *level;
	const char *version;
	int32_t protocol;
	int32_t players;
	int32_t max_players;
	int32_t game_type;
	bool accepts_online_auth;
	bool accepts_self_signed_auth;
} NnLanServer;

typedef struct NnLan NnLan;

typedef struct
{
	bool (*on_request)(void *arg, const nn_addr *from);
	void (*on_signal)(void *arg, const NnLanPeer *from, nn_str signal);
	void *arg;
} NnLanHandler;

NnLan *nn_lan_open(uint16_t port);
void nn_lan_free(NnLan *lan);
bool nn_lan_set_server(NnLan *lan, const NnLanServer *server);
void nn_lan_poll(NnLan *lan, const NnLanHandler *handler);
bool nn_lan_send(NnLan *lan, const NnLanPeer *to, const char *signal);

size_t nn_lan_seal(const uint8_t *payload, size_t len, uint8_t *out, size_t cap);
size_t nn_lan_unseal(const uint8_t *packet, size_t len, uint8_t *out, size_t cap);
