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

#include "nn_ws.h"
#include "nn_internal.h"
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NN_WS_GUID "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
#define NN_WS_MAX_HEAD (16 * 1024)
#define NN_WS_MAX_FRAME_HEAD 14
#define NN_WS_MAX_CONTROL 125
#define NN_WS_WRITE_TIMEOUT_MS 5000
#define NN_WS_CLOSE_TIMEOUT_MS 500

typedef enum
{
	NN_WS_CONTINUATION = 0,
	NN_WS_TEXT = 1,
	NN_WS_BINARY = 2,
	NN_WS_CLOSE = 8,
	NN_WS_PING = 9,
	NN_WS_PONG = 10
} Opcode;

typedef enum
{
	NN_WS_FRAME_OK,
	NN_WS_FRAME_INCOMPLETE,
	NN_WS_FRAME_INVALID
} FrameResult;

typedef struct
{
	Opcode opcode;
	bool fin;
	size_t head_len;
	size_t len;
} Frame;

struct NnWs
{
	NnClient client;
	NnHttpBuf in;
	NnHttpBuf message;
	uint64_t last_read_ms;
	bool in_message;
	bool failed;
};

static bool fail(NnWs *ws, const char *reason)
{
	if (!ws->failed) {
		nn_trace("websocket: %s", reason);
	}
	ws->failed = true;
	return false;
}

static nn_str trim(nn_str s)
{
	while (s.len && (s.buf[0] == ' ' || s.buf[0] == '\t')) {
		++s.buf, --s.len;
	}
	while (s.len && (s.buf[s.len - 1] == ' ' || s.buf[s.len - 1] == '\t' || s.buf[s.len - 1] == '\r')) {
		--s.len;
	}
	return s;
}

static bool has_token(nn_str list, const char *token)
{
	nn_str item;
	while (nn_str_split(list, ',', &item, &list)) {
		if (nn_str_ieq(trim(item), token)) {
			return true;
		}
	}
	return false;
}

static bool send_frame(NnWs *ws, Opcode opcode, nn_str payload)
{
	uint8_t head[NN_WS_MAX_FRAME_HEAD], mask[4];
	size_t n = 0, len_bytes = payload.len <= NN_WS_MAX_CONTROL ? 0 : payload.len <= UINT16_MAX ? 2 : 8;
	if (ws->failed || payload.len > NN_WS_MAX_MESSAGE) {
		return false;
	}
	char *frame = (char *)malloc(sizeof(head) + payload.len);
	if (!frame || RAND_bytes(mask, sizeof(mask)) != 1) {
		free(frame);
		return fail(ws, "unable to build a frame");
	}
	head[n++] = (uint8_t)(0x80 | opcode);
	head[n++] = (uint8_t)(0x80 | (len_bytes == 0 ? payload.len : len_bytes == 2 ? 126 : 127));
	for (size_t i = len_bytes; i > 0; --i) {
		head[n++] = (uint8_t)((uint64_t)payload.len >> ((i - 1) * 8));
	}
	memcpy(head + n, mask, sizeof(mask));
	n += sizeof(mask);
	memcpy(frame, head, n);
	for (size_t i = 0; i < payload.len; ++i) {
		frame[n + i] = (char)(payload.buf[i] ^ mask[i % sizeof(mask)]);
	}
	ws->client.deadline = nn_now_ms() + NN_WS_WRITE_TIMEOUT_MS;
	bool ok = nn_client_send(&ws->client, frame, n + payload.len);
	free(frame);
	return ok || fail(ws, "unable to send");
}

static bool local_host(const char *host)
{
	static const uint8_t loopback6[16] = { [15] = 1 };
	nn_addr addr;
	if (!nn_addr_parse(host, &addr)) {
		return !strcmp(host, "localhost");
	}
	return addr.is_ip6 ? !memcmp(addr.ip, loopback6, sizeof(loopback6)) : addr.ip[0] == 127;
}

static bool header_safe(const char *value)
{
	for (const unsigned char *p = (const unsigned char *)value; *p; ++p) {
		if (*p < 0x20 || *p == 0x7f) {
			return false;
		}
	}
	return true;
}

static bool send_handshake(NnWs *ws, const NnUrl *url, const char *authorization, const char *key)
{
	bool v6 = strchr(url->host, ':') != NULL;
	size_t cap = strlen(url->path) + strlen(authorization) + 1024;
	char port[8] = "", *text = (char *)malloc(cap);
	if (!text) {
		return false;
	}
	if (url->port != (url->https ? 443 : 80)) {
		snprintf(port, sizeof(port), ":%u", (unsigned)url->port);
	}
	int n = snprintf(text, cap,
		"GET %s%s HTTP/1.1\r\n"
		"Host: %s%s%s%s\r\n"
		"User-Agent: CNetherNet\r\n"
		"Upgrade: websocket\r\n"
		"Connection: Upgrade\r\n"
		"Sec-WebSocket-Version: 13\r\n"
		"Sec-WebSocket-Key: %s\r\n"
		"%s%s%s\r\n",
		url->path[0] == '/' ? "" : "/", url->path, v6 ? "[" : "", url->host, v6 ? "]" : "", port, key,
		*authorization ? "Authorization: " : "", authorization, *authorization ? "\r\n" : ""
	);
	bool ok = n > 0 && (size_t)n < cap && nn_client_send(&ws->client, text, (size_t)n);
	free(text);
	return ok;
}

static bool receive_head(NnWs *ws, nn_str *head)
{
	char tmp[4096];
	while (ws->in.len < NN_WS_MAX_HEAD) {
		int n = nn_client_recv(&ws->client, tmp, sizeof(tmp));
		if (n <= 0 || !nn_buf_append(&ws->in, tmp, (size_t)n)) {
			return false;
		}
		for (size_t i = 3; i < ws->in.len; ++i) {
			if (!memcmp(ws->in.data + i - 3, "\r\n\r\n", 4)) {
				*head = nn_str_n(ws->in.data, i + 1);
				return true;
			}
		}
	}
	return false;
}

static bool check_handshake(nn_str head, const char *accept, NnHttpStatus *status)
{
	static const char version[] = "HTTP/1.1 ";
	const size_t version_len = sizeof(version) - 1;
	nn_str line, name, value;
	bool upgrade = false, connection = false, accepted = false;
	if (!nn_str_split(head, '\n', &line, &head) || line.len < version_len + 3 || memcmp(line.buf, version, version_len)) {
		return false;
	}
	*status = (NnHttpStatus)strtol(line.buf + version_len, NULL, 10);
	while (nn_str_split(head, '\n', &line, &head) && nn_str_split(trim(line), ':', &name, &value)) {
		value = trim(value);
		if (nn_str_ieq(name, "Upgrade")) {
			upgrade = nn_str_ieq(value, "websocket");
		} else if (nn_str_ieq(name, "Connection")) {
			connection = connection || has_token(value, "upgrade");
		} else if (nn_str_ieq(name, "Sec-WebSocket-Accept")) {
			accepted = nn_str_eq(value, accept);
		} else if (nn_str_ieq(name, "Sec-WebSocket-Extensions") || nn_str_ieq(name, "Sec-WebSocket-Protocol")) {
			return false;
		}
	}
	return *status == NN_STATUS_SWITCHING_PROTOCOLS && upgrade && connection && accepted;
}

static bool handshake(NnWs *ws, const NnUrl *url, const char *authorization, NnHttpStatus *status)
{
	uint8_t random[16], hash[EVP_MAX_MD_SIZE];
	char key[32], accept[32], challenge[sizeof(key) + sizeof(NN_WS_GUID)];
	unsigned int hash_len = 0;
	nn_str head;
	if (RAND_bytes(random, sizeof(random)) != 1 || !nn_base64_encode(random, sizeof(random), key, sizeof(key))) {
		return false;
	}
	int n = snprintf(challenge, sizeof(challenge), "%s" NN_WS_GUID, key);
	if (EVP_Digest(challenge, (size_t)n, hash, &hash_len, EVP_sha1(), NULL) != 1 || !nn_base64_encode(hash, hash_len, accept, sizeof(accept))) {
		return false;
	}
	if (!send_handshake(ws, url, authorization, key) || !receive_head(ws, &head) || !check_handshake(head, accept, status)) {
		return false;
	}
	ws->in.len -= head.len;
	memmove(ws->in.data, ws->in.data + head.len, ws->in.len);
	return true;
}

NnWs *nn_ws_open(const NnWsConfig *config, NnHttpStatus *status)
{
	const char *authorization = config->authorization ? config->authorization : "";
	bool ws_scheme = !strncmp(config->url, "ws://", 5) || !strncmp(config->url, "wss://", 6);
	size_t cap = strlen(config->url) + 8;
	char *url_text = (char *)malloc(cap);
	NnWs *ws = (NnWs *)calloc(1, sizeof(NnWs));
	NnUrl url;
	*status = NN_STATUS_NONE;
	if (url_text) {
		snprintf(url_text, cap, "%s%s", ws_scheme ? "http" : "", config->url + (ws_scheme ? 2 : 0));
	}
	bool ok = url_text && ws && nn_url_parse(url_text, &url) && header_safe(authorization) && (url.https || local_host(url.host));
	if (ok) {
		ok = nn_client_open(&ws->client, &url, config->ca_store, config->timeout_ms, config->cancel) && handshake(ws, &url, authorization, status);
		ws->last_read_ms = nn_now_ms();
		if (!ok) {
			fail(ws, "unable to connect");
			nn_ws_close(ws);
		}
	} else {
		nn_trace("websocket: %s is not a url to connect to", config->url);
		free(ws);
	}
	free(url_text);
	return ok ? ws : NULL;
}

static FrameResult read_frame_head(const NnWs *ws, const uint8_t *p, size_t left, Frame *out)
{
	if (left < 2) {
		return NN_WS_FRAME_INCOMPLETE;
	}
	size_t len = p[1] & 127, len_bytes = len == 126 ? 2 : len == 127 ? 8 : 0;
	bool reserved_or_masked = (p[0] & 0x70) || (p[1] & 0x80);
	out->opcode = (Opcode)(p[0] & 15);
	out->fin = (p[0] & 0x80) != 0;
	out->head_len = 2 + len_bytes;
	if (left < out->head_len) {
		return NN_WS_FRAME_INCOMPLETE;
	}
	if (len_bytes) {
		uint64_t wide = 0;
		for (size_t i = 0; i < len_bytes; ++i) {
			wide = wide << 8 | p[2 + i];
		}
		len = wide > NN_WS_MAX_MESSAGE ? NN_WS_MAX_MESSAGE + 1 : (size_t)wide;
	}
	out->len = len;

	bool valid = false;
	switch (out->opcode) {
		case NN_WS_CONTINUATION:
			valid = ws->in_message && len <= NN_WS_MAX_MESSAGE - ws->message.len;
			break;
		case NN_WS_TEXT:
		case NN_WS_BINARY:
			valid = !ws->in_message && len <= NN_WS_MAX_MESSAGE;
			break;
		case NN_WS_CLOSE:
		case NN_WS_PING:
		case NN_WS_PONG:
			valid = out->fin && len <= NN_WS_MAX_CONTROL;
			break;
		default:
			break;
	}
	if (reserved_or_masked || !valid) {
		return NN_WS_FRAME_INVALID;
	}
	return left - out->head_len < len ? NN_WS_FRAME_INCOMPLETE : NN_WS_FRAME_OK;
}

static bool handle_frame(NnWs *ws, const Frame *f, nn_str payload, NnWsMessageFunc on_message, void *arg)
{
	switch (f->opcode) {
		case NN_WS_CLOSE:
			send_frame(ws, NN_WS_CLOSE, payload);
			return fail(ws, "closed by the server");
		case NN_WS_PING:
			return send_frame(ws, NN_WS_PONG, payload);
		case NN_WS_PONG:
			return true;
		default:
			break;
	}
	if (!nn_buf_append(&ws->message, payload.buf, payload.len)) {
		return fail(ws, "out of memory");
	}
	ws->in_message = !f->fin;
	if (f->fin) {
		on_message(arg, nn_str_n(ws->message.data, ws->message.len));
		ws->message.len = 0;
	}
	return !ws->failed;
}

bool nn_ws_poll(NnWs *ws, NnWsMessageFunc on_message, void *arg)
{
	size_t before = ws->in.len, at = 0;
	Frame f;
	FrameResult result = NN_WS_FRAME_OK;
	if (ws->failed) {
		return false;
	}
	ws->client.deadline = nn_now_ms() + NN_WS_WRITE_TIMEOUT_MS;
	bool open = nn_client_read_ready(&ws->client, &ws->in, NN_WS_MAX_MESSAGE + NN_WS_MAX_FRAME_HEAD);
	if (ws->in.len > before) {
		ws->last_read_ms = nn_now_ms();
	}
	while (!ws->failed && (result = read_frame_head(ws, (const uint8_t *)ws->in.data + at, ws->in.len - at, &f)) == NN_WS_FRAME_OK) {
		nn_str payload = nn_str_n(ws->in.data + at + f.head_len, f.len);
		at += f.head_len + f.len;
		handle_frame(ws, &f, payload, on_message, arg);
	}
	if (result == NN_WS_FRAME_INVALID) {
		fail(ws, "invalid frame");
	}
	if (at) {
		ws->in.len -= at;
		memmove(ws->in.data, ws->in.data + at, ws->in.len);
	}
	if (!open) {
		fail(ws, "connection lost");
	}
	return !ws->failed;
}

bool nn_ws_send(NnWs *ws, nn_str text)
{
	return send_frame(ws, NN_WS_TEXT, text);
}

bool nn_ws_ping(NnWs *ws)
{
	return send_frame(ws, NN_WS_PING, nn_str_n("", 0));
}

uint64_t nn_ws_idle_ms(const NnWs *ws)
{
	return nn_now_ms() - ws->last_read_ms;
}

void nn_ws_close(NnWs *ws)
{
	if (!ws) {
		return;
	}
	if (!ws->failed && send_frame(ws, NN_WS_CLOSE, nn_str_n("", 0))) {
		nn_client_finish(&ws->client, NN_WS_CLOSE_TIMEOUT_MS);
	}
	nn_client_close(&ws->client);
	nn_buf_free(&ws->in);
	nn_buf_free(&ws->message);
	free(ws);
}
