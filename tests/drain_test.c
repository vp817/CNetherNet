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

#include <nethernet/nn_peer.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#define PORT_URL "http://127.0.0.1:19161"

static bool next_event(NetherNet *nn, NetherNetEvent *ev, int timeout_ms)
{
	for (int i = 0; i < timeout_ms; i += 2) {
		nn_update_cycle(nn);
		if (nn_poll_event(nn, ev)) {
			return true;
		}
		nn_thread_sleep_ms(2);
	}
	return false;
}

static int kick_round(NetherNet *server, NetherNet *client, const uint8_t *big, size_t big_len, int big_count)
{
	NetherNetClientConfig cfg = {0};
	cfg.server_url = PORT_URL;
	cfg.timeout_ms = 15000;
	uint64_t id = 0;
	NetherNetResult r = nn_client_connect(client, &cfg, &id, NULL, 0);
	if (r != NN_SUCCESS) {
		printf("connect failed: %d\n", r);
		return -1;
	}
	NetherNetEvent ev;
	uint64_t server_side = 0;
	while (!server_side && next_event(server, &ev, 5000)) {
		if (ev.type == NN_EVENT_CONNECTED) {
			server_side = ev.connection_id;
		}
		nn_free_event(&ev);
	}
	if (!server_side) {
		return -1;
	}

	for (int i = 0; i < big_count; ++i) {
		if (nn_send(server, server_side, big, big_len, NN_CHANNEL_RELIABLE) != NN_SUCCESS) {
			return -1;
		}
	}
	if (nn_send(server, server_side, "bye", 3, NN_CHANNEL_RELIABLE) != NN_SUCCESS) {
		return -1;
	}
	nn_disconnect(server, server_side);
	nn_update_cycle(server);

	int got_big = 0;
	bool got_bye = false, gone = false;
	for (int i = 0; i < 4000 && !gone; ++i) {
		nn_update_cycle(server);
		nn_update_cycle(client);
		while (nn_poll_event(client, &ev)) {
			if (ev.type == NN_EVENT_DATA && ev.len == big_len && big_count) {
				++got_big;
			} else if (ev.type == NN_EVENT_DATA && ev.len == 3 && !memcmp(ev.data, "bye", 3)) {
				got_bye = true;
			} else if (ev.type == NN_EVENT_DISCONNECTED) {
				gone = true;
			}
			nn_free_event(&ev);
		}
		nn_thread_sleep_ms(2);
	}
	while (nn_poll_event(server, &ev)) {
		nn_free_event(&ev);
	}
	printf("%d big + bye: got %d big, bye %s, disconnect %s\n", big_count, got_big, got_bye ? "arrived" : "LOST", gone ? "seen" : "NOT SEEN");
	return got_bye && gone && got_big == big_count ? 0 : 1;
}

int main(void)
{
	NetherNet *server = (NetherNet *)calloc(1, sizeof(NetherNet));
	server->operator_key_path = "drain_test_operator.pem";
	server->allow_unauthenticated = true;
	NetherNet *client = (NetherNet *)calloc(1, sizeof(NetherNet));
	if (nn_peer_init(server) != NN_SUCCESS || nn_startup(server, PORT_URL) != NN_SUCCESS || nn_peer_init(client) != NN_SUCCESS) {
		puts("startup failed");
		return 1;
	}

	size_t big_len = 200 * 1024;
	uint8_t *big = (uint8_t *)calloc(1, big_len);
	int failed = 0, rounds = 0;
	for (int i = 0; i < 8; ++i, ++rounds) {
		failed += kick_round(server, client, big, big_len, 0) != 0;
	}
	for (int i = 0; i < 4; ++i, ++rounds) {
		failed += kick_round(server, client, big, big_len, 20) != 0;
	}
	free(big);
	nn_destroy(client);
	nn_destroy(server);
	free(client);
	free(server);
	printf("%s (%d of %d rounds failed)\n", failed ? "FAIL" : "PASS", failed, rounds);
	return failed ? 1 : 0;
}
