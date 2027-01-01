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

#include "nn_signaling.h"
#include "nn_internal.h"
#include "nn_ws.h"
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NN_SIGNALING_CONNECT_TIMEOUT_MS 15000
#define NN_SIGNALING_DEFAULT_PING_MS 15000
#define NN_SIGNALING_MAX_SILENT_PINGS 3
#define NN_SIGNALING_MAX_OUTGOING 1024
#define NN_SIGNALING_MAX_ICE_SERVERS 8
#define NN_SIGNALING_MAX_BATCH 64
#define NN_SIGNALING_RETRY_CREDENTIALS_MS 30000

#define NN_METHOD_PING "System_Ping_v1_0"
#define NN_METHOD_TURN_AUTH "Signaling_TurnAuth_v1_0"
#define NN_METHOD_SEND "Signaling_SendClientMessage_v1_0"
#define NN_METHOD_RECEIVE "Signaling_ReceiveMessage_v1_0"
#define NN_METHOD_WEBRTC "Signaling_WebRtc_v1_0"
#define NN_METHOD_DELIVERED "Signaling_DeliveryNotification_V1_0"

typedef enum
{
	NN_FRAME_PING = 0,
	NN_FRAME_SIGNAL = 1,
	NN_FRAME_CREDENTIALS = 2,
	NN_FRAME_ACCEPTED = 3,
	NN_FRAME_DELIVERED = 4
} FrameType;

typedef struct _Outgoing
{
	struct _Outgoing *next;
	size_t len;
} Outgoing;

struct NnSignaling
{
	NetherNetSignalingType type;
	char *url;
	char *authorization;
	char *network_id;
	X509_STORE *ca_store;
	uint64_t ping_interval_ms;
	NnSignalingFunc on_signal;
	void *arg;

	nn_thread_t thread;
	atomic_bool cancel;
	atomic_int status;

	nn_mutex_t mtx;
	Outgoing *head;
	Outgoing *tail;
	size_t count;

	uint64_t next_ping_ms;
	uint64_t next_credentials_ms;
	uint64_t last_request;
	uint64_t credentials_request;
	char *ice_servers[NN_SIGNALING_MAX_ICE_SERVERS];
	int ice_server_count;
};

static bool put(NnHttpBuf *b, const char *text)
{
	return nn_buf_append(b, text, strlen(text));
}

static bool put_quoted(NnHttpBuf *b, nn_str text)
{
	bool ok = put(b, "\"");
	for (size_t i = 0; ok && i < text.len; ++i) {
		unsigned char x = (unsigned char)text.buf[i];
		char escaped[8] = { '\\', (char)x, '\0' };
		if (x == '"' || x == '\\') {
			ok = put(b, escaped);
		} else if (x < 0x20) {
			snprintf(escaped, sizeof(escaped), "\\u%04x", x);
			ok = put(b, escaped);
		} else {
			ok = nn_buf_append(b, text.buf + i, 1);
		}
	}
	return ok && put(b, "\"");
}

static bool enqueue(NnSignaling *s, const NnHttpBuf *text)
{
	Outgoing *o = (Outgoing *)malloc(sizeof(Outgoing) + text->len);
	if (!o) {
		return false;
	}
	o->next = NULL;
	o->len = text->len;
	memcpy(o + 1, text->data, text->len);
	nn_mutex_lock(&s->mtx);
	bool ok = s->count < NN_SIGNALING_MAX_OUTGOING;
	if (ok) {
		*(s->tail ? &s->tail->next : &s->head) = o;
		s->tail = o;
		++s->count;
	}
	nn_mutex_unlock(&s->mtx);
	if (!ok) {
		free(o);
	}
	return ok;
}

static bool send_frame(NnSignaling *s, FrameType type, const char *to, const char *message)
{
	NnHttpBuf b = {0};
	char head[32], id[37];
	snprintf(head, sizeof(head), "{\"Type\":%d", (int)type);
	bool ok = put(&b, head);
	if (to) {
		ok = ok && nn_random_uuid(id)
			&& put(&b, ",\"To\":") && put_quoted(&b, nn_str_c(to))
			&& put(&b, ",\"Message\":") && put_quoted(&b, nn_str_c(message))
			&& put(&b, ",\"MessageId\":") && put_quoted(&b, nn_str_c(id));
	}
	ok = ok && put(&b, "}") && enqueue(s, &b);
	nn_buf_free(&b);
	return ok;
}

static bool put_request(NnHttpBuf *b, uint64_t id, const char *method, nn_str params)
{
	char text[128], id_text[32] = "";
	if (id) {
		snprintf(id_text, sizeof(id_text), "\"id\":%llu,", (unsigned long long)id);
	}
	snprintf(text, sizeof(text), "{\"jsonrpc\":\"2.0\",%s\"method\":\"%s\",\"params\":", id_text, method);
	return put(b, text) && nn_buf_append(b, params.buf, params.len) && put(b, "}");
}

static bool send_request(NnSignaling *s, uint64_t id, const char *method, nn_str params)
{
	NnHttpBuf b = {0};
	bool ok = put_request(&b, id, method, params) && enqueue(s, &b);
	nn_buf_free(&b);
	return ok;
}

static uint64_t next_request(NnSignaling *s)
{
	nn_mutex_lock(&s->mtx);
	uint64_t id = ++s->last_request;
	nn_mutex_unlock(&s->mtx);
	return id;
}

static bool send_to_player(NnSignaling *s, const char *player_id, const char *method, nn_str params)
{
	NnHttpBuf inner = {0}, outer = {0};
	char id[37];
	bool ok = nn_random_uuid(id) && put_request(&inner, 0, method, params)
		&& put(&outer, "{\"toPlayerId\":") && put_quoted(&outer, nn_str_c(player_id))
		&& put(&outer, ",\"messageId\":") && put_quoted(&outer, nn_str_c(id))
		&& put(&outer, ",\"message\":") && put_quoted(&outer, nn_str_n(inner.data, inner.len))
		&& put(&outer, "}")
		&& send_request(s, next_request(s), NN_METHOD_SEND, nn_str_n(outer.data, outer.len));
	nn_buf_free(&inner);
	nn_buf_free(&outer);
	return ok;
}

bool nn_signaling_send(NnSignaling *s, const char *player_id, const char *signal)
{
	if (nn_signaling_get_status(s) != NN_SIGNALING_CONNECTED) {
		return false;
	}
	if (s->type == NN_SIGNALING_WEBSOCKET) {
		return send_frame(s, NN_FRAME_SIGNAL, player_id, signal);
	}
	NnHttpBuf params = {0};
	bool ok = put(&params, "{\"netherNetId\":") && put_quoted(&params, nn_str_c(s->network_id))
		&& put(&params, ",\"message\":") && put_quoted(&params, nn_str_c(signal))
		&& put(&params, "}")
		&& send_to_player(s, player_id, NN_METHOD_WEBRTC, nn_str_n(params.data, params.len));
	nn_buf_free(&params);
	return ok;
}

static bool put_percent_encoded(NnHttpBuf *b, const char *text)
{
	static const char plain[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~";
	bool ok = true;
	for (; ok && *text; ++text) {
		char escaped[4];
		snprintf(escaped, sizeof(escaped), strchr(plain, *text) ? "%c" : "%%%02X", (unsigned char)*text);
		ok = put(b, escaped);
	}
	return ok;
}

static char *ice_server_url(const char *url, const char *username, const char *password)
{
	NnHttpBuf b = {0};
	bool turn = !strncmp(url, "turn:", 5);
	if (!turn && strncmp(url, "stun:", 5)) {
		return NULL;
	}
	bool ok = !turn ? put(&b, url) : put(&b, "turn:") && put_percent_encoded(&b, username) && put(&b, ":") && put_percent_encoded(&b, password) && put(&b, "@") && put(&b, url + 5);
	if (!ok || !nn_buf_append(&b, "", 1)) {
		nn_buf_free(&b);
		return NULL;
	}
	return b.data;
}

static void clear_ice_servers(NnSignaling *s)
{
	for (int i = 0; i < s->ice_server_count; ++i) {
		free(s->ice_servers[i]);
	}
	s->ice_server_count = 0;
}

static void handle_credentials(NnSignaling *s, nn_str json)
{
	double lifetime = 0;
	nn_str server;
	char path[48];
	if (!nn_json_num(json, "$.ExpirationInSeconds", &lifetime) || lifetime <= 0) {
		nn_trace("signaling: invalid turn credentials");
		return;
	}
	clear_ice_servers(s);
	for (int i = 0; i < NN_SIGNALING_MAX_ICE_SERVERS; ++i) {
		snprintf(path, sizeof(path), "$.TurnAuthServers[%d]", i);
		if (!nn_json_find(json, path, &server)) {
			break;
		}
		char *username = nn_json_str(server, "$.Username"), *password = nn_json_str(server, "$.Password"), *url;
		for (int k = 0; s->ice_server_count < NN_SIGNALING_MAX_ICE_SERVERS; ++k) {
			snprintf(path, sizeof(path), "$.Urls[%d]", k);
			if (!(url = nn_json_str(server, path))) {
				break;
			}
			char *full = ice_server_url(url, username ? username : "", password ? password : "");
			if (full) {
				s->ice_servers[s->ice_server_count++] = full;
			}
			free(url);
		}
		free(username);
		free(password);
	}
	if (lifetime > 7 * 24 * 60 * 60) {
		lifetime = 7 * 24 * 60 * 60;
	}
	s->next_credentials_ms = nn_now_ms() + (uint64_t)(lifetime * 750);
	nn_trace("signaling: got %d ice servers", s->ice_server_count);
}

static void deliver(NnSignaling *s, const char *player_id, const char *network_id, const char *signal)
{
	NnSignalingMessage m = {0};
	m.player_id = player_id;
	m.network_id = network_id;
	m.signal = nn_str_c(signal);
	m.ice_servers = (const char **)s->ice_servers;
	m.ice_server_count = s->ice_server_count;
	s->on_signal(s->arg, &m);
}

static void handle_frame(NnSignaling *s, nn_str json)
{
	double type = -1;
	if (!nn_json_num(json, "$.Type", &type)) {
		return;
	}
	char *from = nn_json_str(json, "$.From"), *message = nn_json_str(json, "$.Message");
	switch ((FrameType)(int)type) {
		case NN_FRAME_SIGNAL:
			if (from && message) {
				deliver(s, from, from, message);
			}
			break;
		case NN_FRAME_CREDENTIALS:
			if (from && message && !strcmp(from, "Server")) {
				handle_credentials(s, nn_str_c(message));
			}
			break;
		case NN_FRAME_PING:
			nn_trace("signaling: the service reported %s", message ? message : "an error");
			break;
		default:
			break;
	}
	free(from);
	free(message);
}

static void confirm_delivery(NnSignaling *s, const char *player_id, const char *message_id)
{
	NnHttpBuf params = {0};
	if (put(&params, "{\"messageId\":") && put_quoted(&params, nn_str_c(message_id)) && put(&params, "}")) {
		send_to_player(s, player_id, NN_METHOD_DELIVERED, nn_str_n(params.data, params.len));
	}
	nn_buf_free(&params);
}

static void handle_player_message(NnSignaling *s, nn_str envelope)
{
	char *from = nn_json_str(envelope, "$.From"), *id = nn_json_str(envelope, "$.Id"), *message = nn_json_str(envelope, "$.Message");
	nn_str inner = nn_str_c(message);
	char *method = nn_json_str(inner, "$.method");
	if (from && method && !strcmp(method, NN_METHOD_WEBRTC)) {
		char *network_id = nn_json_str(inner, "$.params.netherNetId"), *signal = nn_json_str(inner, "$.params.message");
		if (network_id && signal) {
			if (id) {
				confirm_delivery(s, from, id);
			}
			deliver(s, from, network_id, signal);
		}
		free(network_id);
		free(signal);
	} else if (message && !method) {
		nn_trace("signaling: the service reported %s", message);
	}
	free(from);
	free(id);
	free(message);
	free(method);
}

static bool list_item(nn_str json, int index, nn_str *item)
{
	char path[16];
	size_t i = 0;
	while (i < json.len && (json.buf[i] == ' ' || json.buf[i] == '\t' || json.buf[i] == '\r' || json.buf[i] == '\n')) {
		++i;
	}
	if (i >= json.len || json.buf[i] != '[') {
		*item = json;
		return index == 0 && i < json.len;
	}
	snprintf(path, sizeof(path), "$[%d]", index);
	return index < NN_SIGNALING_MAX_BATCH && nn_json_find(json, path, item);
}

static void handle_rpc(NnSignaling *s, nn_str json)
{
	nn_str id, params, item;
	double number = 0;
	bool has_id = nn_json_find(json, "$.id", &id);
	char *method = nn_json_str(json, "$.method");
	if (method && has_id) {
		NnHttpBuf b = {0};
		if (put(&b, "{\"jsonrpc\":\"2.0\",\"id\":") && nn_buf_append(&b, id.buf, id.len) && put(&b, ",\"result\":null}")) {
			enqueue(s, &b);
		}
		nn_buf_free(&b);
	}
	if (method && !strcmp(method, NN_METHOD_RECEIVE) && nn_json_find(json, "$.params", &params)) {
		for (int i = 0; list_item(params, i, &item); ++i) {
			handle_player_message(s, item);
		}
	} else if (!method && has_id && s->credentials_request && nn_json_num(json, "$.id", &number) && number == (double)s->credentials_request) {
		s->credentials_request = 0;
		if (nn_json_find(json, "$.result", &item)) {
			handle_credentials(s, item);
		}
	}
	free(method);
}

static void on_text(void *arg, nn_str text)
{
	NnSignaling *s = (NnSignaling *)arg;
	nn_str item;
	if (s->type == NN_SIGNALING_WEBSOCKET) {
		handle_frame(s, text);
		return;
	}
	for (int i = 0; list_item(text, i, &item); ++i) {
		handle_rpc(s, item);
	}
}

static bool send_queued(NnSignaling *s, NnWs *ws)
{
	nn_mutex_lock(&s->mtx);
	Outgoing *o = s->head;
	s->head = s->tail = NULL;
	s->count = 0;
	nn_mutex_unlock(&s->mtx);
	bool ok = true;
	while (o) {
		Outgoing *next = o->next;
		ok = ok && nn_ws_send(ws, nn_str_n((const char *)(o + 1), o->len));
		free(o);
		o = next;
	}
	return ok;
}

static void keep_alive(NnSignaling *s, NnWs *ws)
{
	uint64_t now = nn_now_ms();
	bool rpc = s->type == NN_SIGNALING_JSON_RPC;
	const nn_str empty = nn_str_c("{}");
	if (now >= s->next_ping_ms) {
		s->next_ping_ms = now + s->ping_interval_ms;
		nn_ws_ping(ws);
		if (rpc) {
			send_request(s, next_request(s), NN_METHOD_PING, empty);
		} else {
			send_frame(s, NN_FRAME_PING, NULL, NULL);
		}
	}
	if (rpc && now >= s->next_credentials_ms) {
		s->next_credentials_ms = now + NN_SIGNALING_RETRY_CREDENTIALS_MS;
		s->credentials_request = next_request(s);
		send_request(s, s->credentials_request, NN_METHOD_TURN_AUTH, empty);
	}
}

static NN_THREAD_RETURN signaling_thread(void *arg)
{
	NnSignaling *s = (NnSignaling *)arg;
	NnWsConfig config = { s->url, s->authorization, s->ca_store, NN_SIGNALING_CONNECT_TIMEOUT_MS, &s->cancel };
	NnHttpStatus http_status;
	NnWs *ws = nn_ws_open(&config, &http_status);
	if (ws) {
		s->next_ping_ms = nn_now_ms() + s->ping_interval_ms;
		atomic_store(&s->status, NN_SIGNALING_CONNECTED);
		nn_trace("signaling: connected");
	} else {
		nn_trace("signaling: unable to connect, status %d", (int)http_status);
	}
	while (ws && !atomic_load(&s->cancel) && nn_ws_poll(ws, on_text, s) && nn_ws_idle_ms(ws) < s->ping_interval_ms * NN_SIGNALING_MAX_SILENT_PINGS) {
		keep_alive(s, ws);
		if (!send_queued(s, ws)) {
			break;
		}
		nn_thread_sleep_ms(5);
	}
	nn_ws_close(ws);
	bool refused = !ws && (http_status == NN_STATUS_UNAUTHORIZED || http_status == NN_STATUS_FORBIDDEN);
	atomic_store(&s->status, refused ? NN_SIGNALING_UNAUTHORIZED : NN_SIGNALING_DISCONNECTED);
	return 0;
}

static char *join(const char *a, const char *b, const char *c)
{
	size_t cap = strlen(a) + strlen(b) + strlen(c) + 1;
	char *out = (char *)malloc(cap);
	if (out) {
		snprintf(out, cap, "%s%s%s", a, b, c);
	}
	return out;
}

static char *service_url(const char *base, const char *path, const char *id)
{
	char *url = join(base, "", "");
	size_t len = url ? strlen(url) : 0;
	while (len && url[len - 1] == '/') {
		url[--len] = '\0';
	}
	char *out = url ? join(url, path, id) : NULL;
	free(url);
	return out;
}

static void free_signaling(NnSignaling *s)
{
	while (s->head) {
		Outgoing *next = s->head->next;
		free(s->head);
		s->head = next;
	}
	clear_ice_servers(s);
	free(s->url);
	free(s->authorization);
	free(s->network_id);
	X509_STORE_free(s->ca_store);
	nn_mutex_destroy(&s->mtx);
	free(s);
}

NnSignaling *nn_signaling_open(const NetherNetSignalingConfig *config, X509_STORE *ca_store, NnSignalingFunc on_signal, void *arg)
{
	NnSignaling *s = (NnSignaling *)calloc(1, sizeof(NnSignaling));
	if (!s) {
		return NULL;
	}
	bool rpc = config->type == NN_SIGNALING_JSON_RPC;
	nn_mutex_init(&s->mtx);
	s->type = config->type;
	s->url = service_url(config->url, rpc ? "/ws/v1.0/messaging/connect" : "/ws/v1.0/signaling/", rpc ? "" : config->network_id);
	s->authorization = join(config->token, "", "");
	s->network_id = join(config->network_id, "", "");
	s->ping_interval_ms = config->ping_interval_ms > 0 ? (uint64_t)config->ping_interval_ms : NN_SIGNALING_DEFAULT_PING_MS;
	s->on_signal = on_signal;
	s->arg = arg;
	if (ca_store && X509_STORE_up_ref(ca_store) == 1) {
		s->ca_store = ca_store;
	}
	atomic_store(&s->status, NN_SIGNALING_CONNECTING);
	if (!s->url || !s->authorization || !s->network_id || nn_thread_create(&s->thread, signaling_thread, s)) {
		free_signaling(s);
		return NULL;
	}
	return s;
}

void nn_signaling_close(NnSignaling *s)
{
	if (s) {
		atomic_store(&s->cancel, true);
		nn_thread_join(s->thread);
		free_signaling(s);
	}
}

NetherNetSignalingStatus nn_signaling_get_status(const NnSignaling *s)
{
	return (NetherNetSignalingStatus)atomic_load(&s->status);
}
