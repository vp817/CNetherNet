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

#include "check.h"
#include "signal_client.h"
#include "nethernet/nn_ws.h"
#include <openssl/evp.h>
#include "nethernet/nn_juice_filter.h"
#undef recvfrom
#if !defined(_WIN32) && !defined(__WIN32__) && !defined(_WIN64)
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
#define INVALID_SOCKET -1
#define closesocket close
#endif

#define PORT 19196
#define URL "ws://127.0.0.1:19196"
#define PLAYER "8001"
#define HOST "08227b9a-d4bd-47f6-b877-e0aa6ce327c1"
#define PLAYER_UUID "3f2504e0-4f89-41d3-9a0c-0305e82c3301"
#define MESSAGE_UUID "6ba7b810-9dad-41d1-80b4-00c04fd430c8"

typedef enum
{
	FRAME_CONTINUATION = 0,
	FRAME_TEXT = 1,
	FRAME_CLOSE = 8,
	FRAME_PING = 9,
	FRAME_PONG = 10
} FrameOpcode;

typedef struct
{
	nn_thread_t thread;
	nn_mutex_t mtx;
	atomic_bool stop;
	atomic_bool silent;
	atomic_int pongs;
	atomic_int closes;
	atomic_bool slow;
	atomic_int unmasked;
	nn_socket_t listener;
	nn_socket_t fd;
	bool upgraded;
	bool rpc;
	int next_id;
	NnHttpBuf in;
	char request[2048];
	char *texts[4096];
	size_t text_count;
	SignalClient *player;
	atomic_int host;
} Service;

typedef enum
{
	HOST_NONE = 0,
	HOST_ANSWERS,
	HOST_REFUSES,
	HOST_SILENT,
	HOST_SHARES_PORT
} HostMode;

#define OTHER_PLAYERS 15

typedef struct
{
	nn_thread_t thread;
	atomic_bool stop;
	atomic_int answers;
	nn_socket_t client_side;
	nn_socket_t server_side;
	struct sockaddr_in client;
	struct sockaddr_in server;
	int port;
} SharedPort;

static SharedPort shared_port;

static Service service;
static NetherNet *server;

static char *format(const char *text, const char *a, const char *b)
{
	size_t cap = strlen(text) + strlen(a) + strlen(b) + 1;
	char *out = (char *)malloc(cap);
	const char *values[2] = { a, b };
	size_t n = 0, used = 0;
	for (; *text; ++text) {
		if (*text == '#' && used < 2) {
			memcpy(out + n, values[used], strlen(values[used]));
			n += strlen(values[used++]);
		} else {
			out[n++] = *text;
		}
	}
	out[n] = '\0';
	return out;
}

static char *quoted(const char *text)
{
	char *out = (char *)malloc(strlen(text) * 2 + 3);
	size_t n = 0;
	out[n++] = '"';
	for (; *text; ++text) {
		if (*text == '"' || *text == '\\' || *text == '\r' || *text == '\n') {
			out[n++] = '\\';
		}
		out[n++] = *text == '\r' ? 'r' : *text == '\n' ? 'n' : *text;
	}
	out[n++] = '"';
	out[n] = '\0';
	return out;
}

static void send_bytes(const void *data, size_t len)
{
	const char *p = (const char *)data;
	nn_mutex_lock(&service.mtx);
	while (len && service.fd != INVALID_SOCKET) {
		int n = (int)send(service.fd, p, (int)len, 0);
		if (n <= 0) {
			break;
		}
		p += n;
		len -= (size_t)n;
	}
	nn_mutex_unlock(&service.mtx);
}

static void send_frame(FrameOpcode opcode, bool fin, const char *data, size_t len)
{
	uint8_t *frame = (uint8_t *)malloc(len + 10);
	size_t n = 0, len_bytes = len < 126 ? 0 : len <= UINT16_MAX ? 2 : 8;
	frame[n++] = (uint8_t)(opcode | (fin ? 0x80 : 0));
	frame[n++] = (uint8_t)(len_bytes == 0 ? len : len_bytes == 2 ? 126 : 127);
	for (size_t i = len_bytes; i > 0; --i) {
		frame[n++] = (uint8_t)((uint64_t)len >> ((i - 1) * 8));
	}
	memcpy(frame + n, data, len);
	send_bytes(frame, n + len);
	free(frame);
}

static void send_text(char *text)
{
	send_frame(FRAME_TEXT, true, text, strlen(text));
	free(text);
}

static void answer_handshake(void)
{
	const char *key = strstr(service.request, "Sec-WebSocket-Key: ");
	char challenge[128], accept[64], response[256];
	unsigned char hash[EVP_MAX_MD_SIZE];
	unsigned int hash_len = 0;
	if (strstr(service.request, "MCToken hang")) {
		return;
	}
	if (strstr(service.request, "MCToken bad") || !key) {
		static const char refused[] = "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n";
		send_bytes(refused, sizeof(refused) - 1);
		return;
	}
	bool forged = strstr(service.request, "MCToken forged") != NULL;
	int n = snprintf(challenge, sizeof(challenge), "%.24s%s", key + 19, forged ? "" : "258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
	EVP_Digest(challenge, (size_t)n, hash, &hash_len, EVP_sha1(), NULL);
	nn_base64_encode(hash, hash_len, accept, sizeof(accept));
	n = snprintf(response, sizeof(response), "HTTP/1.1 101 Switching Protocols\r\nupgrade: WebSocket\r\nConnection: keep-alive, Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", accept);
	send_bytes(response, (size_t)n);
	service.upgraded = true;
}

static void to_player(const char *signal)
{
	if (service.player && signal) {
		signal_client_receive(service.player, nn_str_c(signal));
	}
}

static nn_socket_t udp_socket(uint32_t ip, int *port)
{
	struct sockaddr_in a;
	socklen_t len = sizeof(a);
	nn_socket_t fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
	memset(&a, 0, sizeof(a));
	a.sin_family = AF_INET;
	a.sin_addr.s_addr = htonl(ip);
	bind(fd, (struct sockaddr *)&a, sizeof(a));
	getsockname(fd, (struct sockaddr *)&a, &len);
	*port = ntohs(a.sin_port);
	return fd;
}

static bool is_check_answer(const unsigned char *p, int len)
{
	return len >= 20 && p[0] == 0x01 && p[1] == 0x01 && p[4] == 0x21 && p[5] == 0x12 && p[6] == 0xA4 && p[7] == 0x42;
}

static NN_THREAD_RETURN shared_port_thread(void *arg)
{
	SharedPort *s = (SharedPort *)arg;
	static char data[65536];
	while (!atomic_load(&s->stop)) {
		struct timeval timeout = { 0, 10000 };
		struct sockaddr_in from;
		socklen_t from_len = sizeof(from);
		fd_set reading;
		FD_ZERO(&reading);
		FD_SET(s->client_side, &reading);
		FD_SET(s->server_side, &reading);
		if (select((int)(s->client_side > s->server_side ? s->client_side : s->server_side) + 1, &reading, NULL, NULL, &timeout) <= 0) {
			continue;
		}
		if (FD_ISSET(s->client_side, &reading)) {
			int n = (int)recvfrom(s->client_side, data, sizeof(data), 0, (struct sockaddr *)&from, &from_len);
			if (n > 0) {
				s->client = from;
				sendto(s->server_side, data, n, 0, (struct sockaddr *)&s->server, sizeof(s->server));
			}
		}
		from_len = sizeof(from);
		if (FD_ISSET(s->server_side, &reading)) {
			int n = (int)recvfrom(s->server_side, data, sizeof(data), 0, (struct sockaddr *)&from, &from_len);
			if (n > 0) {
				sendto(s->client_side, data, n, 0, (struct sockaddr *)&s->client, sizeof(s->client));
			}
			if (is_check_answer((const unsigned char *)data, n)) {
				static const char unauthorized[] = { 0x00, 0x09, 0x00, 0x04, 0x00, 0x00, 0x04, 0x01 };
				char refusal[28];
				memcpy(refusal, data, 20);
				refusal[1] = 0x11;
				refusal[2] = 0;
				refusal[3] = sizeof(unauthorized);
				memcpy(refusal + 20, unauthorized, sizeof(unauthorized));
				for (int i = 0; i < OTHER_PLAYERS; ++i) {
					sendto(s->client_side, refusal, sizeof(refusal), 0, (struct sockaddr *)&s->client, sizeof(s->client));
				}
				atomic_fetch_add(&s->answers, 1);
			}
		}
	}
	closesocket(s->client_side);
	closesocket(s->server_side);
	return 0;
}

static bool share_port(const char *candidate)
{
	char ip[64];
	int port = 0, unused;
	if (shared_port.port || sscanf(candidate, "candidate:%*s %*d %*s %*u %63s %d typ host", ip, &port) != 2 || strchr(ip, ':')) {
		return false;
	}
	memset(&shared_port.server, 0, sizeof(shared_port.server));
	shared_port.server.sin_family = AF_INET;
	shared_port.server.sin_port = htons((uint16_t)port);
	inet_pton(AF_INET, ip, &shared_port.server.sin_addr);
	shared_port.client_side = udp_socket(INADDR_LOOPBACK, &shared_port.port);
	shared_port.server_side = udp_socket(INADDR_ANY, &unused);
	return !nn_thread_create(&shared_port.thread, shared_port_thread, &shared_port);
}

static void host_send(const char *type, uint64_t id, const char *data, size_t len)
{
	char *signal = nn_signal_format(type, id, data, len), *text = quoted(signal);
	char *inner = format("{\"jsonrpc\":\"2.0\",\"method\":\"Signaling_WebRtc_v1_0\",\"params\":{\"netherNetId\":\"" HOST "\",\"message\":#}}", text, ""), *message = quoted(inner);
	send_text(format("{\"jsonrpc\":\"2.0\",\"id\":\"h\",\"method\":\"Signaling_ReceiveMessage_v1_0\",\"params\":[{\"From\":\"" PLAYER_UUID "\",\"Message\":#,\"Id\":\"" MESSAGE_UUID "\"}]}", message, ""));
	free(signal);
	free(text);
	free(inner);
	free(message);
}

static void host_receive(const char *signal)
{
	NnSignal offer;
	if (!nn_signal_parse(nn_str_c(signal), &offer) || offer.type != NN_SIGNAL_OFFER) {
		return;
	}
	if (atomic_load(&service.host) == HOST_REFUSES) {
		host_send(NN_SIGNAL_CONNECT_ERROR, offer.connection_id, "13", 2);
	}
	if (atomic_load(&service.host) != HOST_ANSWERS && atomic_load(&service.host) != HOST_SHARES_PORT) {
		return;
	}
	NnHttpCall call = {0};
	int status = 0;
	size_t len = 0;
	call.method = "POST";
	call.url = "http://127.0.0.1:19195/v1/join/4242";
	call.content_type = "application/sdp";
	call.body = offer.data.buf;
	call.body_len = offer.data.len;
	call.timeout_ms = 5000;
	call.max_response = 65536;
	char *answer = nn_http_call(&call, &status, &len);
	if (answer && status == 200) {
		char bare[8192];
		size_t n = 0;
		host_send(NN_SIGNAL_CONNECT_RESPONSE, offer.connection_id + 1, "not for this offer", 18);
		for (const char *line = answer; *line; line += strcspn(line, "\n") + 1) {
			size_t size = strcspn(line, "\n") + 1;
			if (strncmp(line, "a=candidate:", 12) && strncmp(line, "a=end-of-candidates", 19)) {
				memcpy(bare + n, line, size);
				n += size;
			}
		}
		host_send(NN_SIGNAL_CONNECT_RESPONSE, offer.connection_id, bare, n);
		for (const char *line = answer; *line; line += strcspn(line, "\n") + 1) {
			if (!strncmp(line, "a=candidate:", 12) && atomic_load(&service.host) == HOST_SHARES_PORT) {
				if (share_port(line + 2)) {
					char shared[128];
					int size = snprintf(shared, sizeof(shared), "candidate:1 1 udp 2122317823 127.0.0.1 %d typ host", shared_port.port);
					host_send(NN_SIGNAL_CANDIDATE_ADD, offer.connection_id, shared, (size_t)size);
				}
			} else if (!strncmp(line, "a=candidate:", 12)) {
				host_send(NN_SIGNAL_CANDIDATE_ADD, offer.connection_id, line + 2, strcspn(line, "\r\n") - 2);
			}
		}
	}
	free(answer);
}

static void handle_rpc(nn_str text)
{
	char *method = nn_json_str(text, "$.method"), *message = nn_json_str(text, "$.params.message");
	nn_str id;
	if (method && nn_json_find(text, "$.id", &id)) {
		char *id_text = (char *)malloc(id.len + 1);
		snprintf(id_text, id.len + 1, "%.*s", (int)id.len, id.buf);
		bool turn = !strcmp(method, "Signaling_TurnAuth_v1_0");
		send_text(format("{\"jsonrpc\":\"2.0\",\"id\":#,\"result\":#}", id_text, turn ? "{\"ExpirationInSeconds\":3600,\"TurnAuthServers\":[]}" : "null"));
		free(id_text);
	}
	if (message) {
		char *signal = nn_json_str(nn_str_c(message), "$.params.message");
		to_player(signal);
		if (signal && atomic_load(&service.host)) {
			host_receive(signal);
		}
		free(signal);
	}
	free(method);
	free(message);
}

static void handle_text(const char *data, size_t len)
{
	char *text = (char *)malloc(len + 1);
	memcpy(text, data, len);
	text[len] = '\0';
	if (service.rpc) {
		handle_rpc(nn_str_n(text, len));
	} else {
		char *signal = nn_json_str(nn_str_n(text, len), "$.Message");
		to_player(signal);
		free(signal);
	}
	nn_mutex_lock(&service.mtx);
	if (service.text_count < sizeof(service.texts) / sizeof(service.texts[0])) {
		service.texts[service.text_count++] = text;
	} else {
		free(text);
	}
	nn_mutex_unlock(&service.mtx);
}

static bool handle_frame(void)
{
	uint8_t *p = (uint8_t *)service.in.data;
	size_t left = service.in.len;
	if (left < 2) {
		return false;
	}
	size_t len = p[1] & 127, len_bytes = len == 126 ? 2 : len == 127 ? 8 : 0, head = 2 + len_bytes + 4;
	if (!(p[1] & 0x80)) {
		atomic_fetch_add(&service.unmasked, 1);
	}
	if (left < head) {
		return false;
	}
	for (size_t i = 0; i < len_bytes; ++i) {
		len = (i ? len << 8 : 0) | p[2 + i];
	}
	if (left - head < len) {
		return false;
	}
	for (size_t i = 0; i < len; ++i) {
		p[head + i] ^= p[head - 4 + i % 4];
	}
	const char *payload = (const char *)p + head;
	switch ((FrameOpcode)(p[0] & 15)) {
		case FRAME_TEXT:
			handle_text(payload, len);
			break;
		case FRAME_PING:
			if (!atomic_load(&service.silent)) {
				send_frame(FRAME_PONG, true, payload, len);
			}
			break;
		case FRAME_PONG:
			atomic_fetch_add(&service.pongs, len == 4 && !memcmp(payload, "echo", 4) ? 1 : 1000);
			break;
		case FRAME_CLOSE:
			atomic_fetch_add(&service.closes, 1);
			break;
		default:
			break;
	}
	service.in.len -= head + len;
	memmove(service.in.data, service.in.data + head + len, service.in.len);
	return true;
}

static void drop_connection(void)
{
	nn_mutex_lock(&service.mtx);
	if (service.fd != INVALID_SOCKET) {
		closesocket(service.fd);
		service.fd = INVALID_SOCKET;
	}
	nn_mutex_unlock(&service.mtx);
	service.in.len = 0;
	service.upgraded = false;
}

static void receive(void)
{
	char data[16384];
	int n = (int)recv(service.fd, data, (int)sizeof(data), 0);
	if (n <= 0) {
		drop_connection();
		return;
	}
	nn_buf_append(&service.in, data, (size_t)n);
	if (!service.upgraded && service.in.len > 4 && !memcmp(service.in.data + service.in.len - 4, "\r\n\r\n", 4)) {
		snprintf(service.request, sizeof(service.request), "%.*s", (int)service.in.len, service.in.data);
		service.in.len = 0;
		answer_handshake();
	}
	while (service.upgraded && handle_frame()) {
		continue;
	}
}

static NN_THREAD_RETURN service_thread(void *arg)
{
	(void)arg;
	while (!atomic_load(&service.stop)) {
		struct timeval timeout = { 0, 10000 };
		fd_set reading;
		nn_socket_t fd = service.fd;
		bool open = fd != INVALID_SOCKET;
		FD_ZERO(&reading);
		FD_SET(service.listener, &reading);
		if (open) {
			FD_SET(fd, &reading);
		}
		if (select((int)(open && fd > service.listener ? fd : service.listener) + 1, &reading, NULL, NULL, &timeout) <= 0) {
			continue;
		}
		if (open && FD_ISSET(fd, &reading)) {
			if (atomic_load(&service.slow)) {
				nn_thread_sleep_ms(50);
			}
			receive();
		}
		if (FD_ISSET(service.listener, &reading)) {
			drop_connection();
			service.fd = accept(service.listener, NULL, NULL);
		}
	}
	return 0;
}

static bool service_start(void)
{
	struct sockaddr_in a;
	int on = 1;
	memset(&a, 0, sizeof(a));
	a.sin_family = AF_INET;
	a.sin_port = htons(PORT);
	a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	nn_mutex_init(&service.mtx);
	service.fd = INVALID_SOCKET;
	service.listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
	setsockopt(service.listener, SOL_SOCKET, SO_REUSEADDR, (const char *)&on, sizeof(on));
	return !bind(service.listener, (struct sockaddr *)&a, sizeof(a)) && !listen(service.listener, 4) && !nn_thread_create(&service.thread, service_thread, NULL);
}

static void service_stop(void)
{
	atomic_store(&service.stop, true);
	nn_thread_join(service.thread);
	drop_connection();
	closesocket(service.listener);
	for (size_t i = 0; i < service.text_count; ++i) {
		free(service.texts[i]);
	}
	nn_buf_free(&service.in);
	nn_mutex_destroy(&service.mtx);
}

static int count_texts(const char *part)
{
	int n = 0;
	nn_mutex_lock(&service.mtx);
	for (size_t i = 0; i < service.text_count; ++i) {
		n += strstr(service.texts[i], part) != NULL;
	}
	nn_mutex_unlock(&service.mtx);
	return n;
}

static bool wait_texts(const char *part, int count)
{
	for (int i = 0; i < 500 && count_texts(part) < count; ++i) {
		nn_thread_sleep_ms(10);
	}
	return count_texts(part) >= count;
}

static bool wait_status(NetherNetSignalingStatus status)
{
	for (int i = 0; i < 500 && nn_signaling_status(server) != status; ++i) {
		nn_thread_sleep_ms(10);
	}
	return nn_signaling_status(server) == status;
}

static NetherNetResult start(NetherNetSignalingType type, const char *url, const char *token, const char *network_id)
{
	NetherNetSignalingConfig config = { type, url, token, network_id, 200 };
	return nn_signaling_start(server, &config);
}

static bool connect_to_service(void)
{
	NetherNetSignalingType type = service.rpc ? NN_SIGNALING_JSON_RPC : NN_SIGNALING_WEBSOCKET;
	return start(type, URL, "MCToken test", "7001") == NN_SUCCESS && wait_status(NN_SIGNALING_CONNECTED);
}

static void player_send(void *arg, const char *signal)
{
	(void)arg;
	char *text = quoted(signal);
	if (!service.rpc) {
		send_text(format("{\"Type\":1,\"From\":\"" PLAYER "\",\"Message\":#,\"MessageId\":\"" MESSAGE_UUID "\"}", text, ""));
	} else {
		char id[16], *inner = format("{\"jsonrpc\":\"2.0\",\"method\":\"Signaling_WebRtc_v1_0\",\"params\":{\"netherNetId\":\"" PLAYER "\",\"message\":#}}", text, ""), *message = quoted(inner);
		bool list = ++service.next_id % 2;
		snprintf(id, sizeof(id), "\"s-%d\"", service.next_id);
		send_text(format(list ? "{\"jsonrpc\":\"2.0\",\"id\":#,\"method\":\"Signaling_ReceiveMessage_v1_0\",\"params\":[{\"From\":\"" PLAYER_UUID "\",\"Message\":#,\"Id\":\"" MESSAGE_UUID "\"}]}"
				: "[{\"jsonrpc\":\"2.0\",\"id\":#,\"method\":\"Signaling_ReceiveMessage_v1_0\",\"params\":{\"From\":\"" PLAYER_UUID "\",\"Message\":#,\"Id\":\"" MESSAGE_UUID "\"}}]", id, message));
		free(inner);
		free(message);
	}
	free(text);
}

static bool wait_event(NetherNetEventType type, NetherNetEvent *ev)
{
	for (uint64_t end = nn_now_ms() + 10000; nn_now_ms() < end;) {
		nn_update_cycle(server);
		while (nn_poll_event(server, ev)) {
			if (ev->type == type) {
				return true;
			}
			nn_free_event(ev);
		}
		nn_thread_sleep_ms(2);
	}
	return false;
}

static void test_join(void)
{
	SignalClient player = {0};
	NetherNetEvent ev;
	int received = 0;
	player.send = player_send;
	player.id = 77;
	service.player = &player;
	check(signal_client_offer(&player), "offer");
	if (check(wait_event(NN_EVENT_CONNECTED, &ev), "join through the service")) {
		uint64_t id = ev.connection_id;
		check(!strcmp(ev.network_id, PLAYER) && ev.remote_address[0], "who joined");
		rtcSendMessage(player.reliable, "\0hello", 6);
		if (check(wait_event(NN_EVENT_DATA, &ev), "data from the player")) {
			check(ev.connection_id == id && ev.len == 5 && !memcmp(ev.data, "hello", 5), "content of the data");
			nn_free_event(&ev);
		}
		nn_send(server, id, "world", 5, NN_CHANNEL_RELIABLE);
		for (int i = 0; i < 500 && !received; ++i) {
			nn_thread_sleep_ms(10);
			received = atomic_load(&player.received_len);
		}
		check(received == 5 && !memcmp(player.received, "world", 5), "data to the player");
		signal_client_send(&player, NN_SIGNAL_CONNECT_ERROR, "1");
		check(wait_event(NN_EVENT_DISCONNECTED, &ev) && ev.connection_id == id, "player who gives up");
	}
	service.player = NULL;
	signal_client_close(&player);
	player_send(NULL, "CONNECTREQUEST 5 not a sdp");
	check(wait_texts("CONNECTERROR 5 13", 1), "refused sdp");
}

static void test_start(void)
{
	check(nn_signaling_status(server) == NN_SIGNALING_OFF, "off at first");
	check(start(NN_SIGNALING_WEBSOCKET, URL, "MCToken test", "7001") == NN_NOT_INITIALIZED, "start before the server");
	check(nn_startup(server, "http://127.0.0.1:19195") == NN_SUCCESS, "server start");
	check(start(NN_SIGNALING_WEBSOCKET, NULL, "MCToken test", "7001") == NN_INVALID_ARGS, "no url");
	check(start(NN_SIGNALING_WEBSOCKET, URL, NULL, "7001") == NN_INVALID_ARGS, "no token");
	check(start(NN_SIGNALING_WEBSOCKET, URL, "MCToken test", "70 01") == NN_INVALID_ARGS, "invalid network id");
	check(start(NN_SIGNALING_WEBSOCKET, "ws://192.0.2.1", "MCToken test", "7001") == NN_SUCCESS && wait_status(NN_SIGNALING_DISCONNECTED), "no token over the network without tls");
	check(start(NN_SIGNALING_WEBSOCKET, URL, "MCToken te\r\nst", "7001") == NN_SUCCESS && wait_status(NN_SIGNALING_DISCONNECTED), "token with a line break");
	check(start(NN_SIGNALING_WEBSOCKET, URL, "MCToken bad", "7001") == NN_SUCCESS && wait_status(NN_SIGNALING_UNAUTHORIZED), "refused token");
	check(start(NN_SIGNALING_WEBSOCKET, URL, "MCToken forged", "7001") == NN_SUCCESS && wait_status(NN_SIGNALING_DISCONNECTED), "wrong handshake");
	check(start(NN_SIGNALING_WEBSOCKET, URL, "MCToken hang", "7001") == NN_SUCCESS, "service that never answers");
	nn_thread_sleep_ms(100);
	uint64_t before = nn_now_ms();
	check(nn_signaling_status(server) == NN_SIGNALING_CONNECTING, "still connecting");
	nn_signaling_stop(server);
	check(nn_now_ms() - before < 1000 && nn_signaling_status(server) == NN_SIGNALING_OFF, "stop while connecting");
	check(start(NN_SIGNALING_WEBSOCKET, URL "/", "MCToken test", "7001") == NN_SUCCESS && wait_status(NN_SIGNALING_CONNECTED), "connect");
	check(!strncmp(service.request, "GET /ws/v1.0/signaling/7001 HTTP/1.1\r\n", 38) && strstr(service.request, "\r\nAuthorization: MCToken test\r\n"), "request");
	check(start(NN_SIGNALING_WEBSOCKET, URL, "MCToken test", "7001") == NN_ALREADY_INITIALIZED, "start twice");
}

static void test_frames(void)
{
	static const struct
	{
		const char *name;
		size_t len;
		uint8_t bytes[10];
	} broken[] = {
		{ "reserved bit", 2, { 0xc1, 0 } },
		{ "masked frame", 6, { 0x81, 0x80 } },
		{ "unknown opcode", 2, { 0x83, 0 } },
		{ "long ping", 4, { 0x89, 126, 0, 126 } },
		{ "ping in parts", 2, { 0x09, 0 } },
		{ "huge frame", 10, { 0x81, 127, 0, 0, 0, 0, 0, 4, 0, 1 } },
		{ "huge length", 10, { 0x81, 127, 255, 255, 255, 255, 255, 255, 255, 255 } },
		{ "continuation of nothing", 2, { 0x80, 0 } },
		{ "text inside a text", 4, { 0x01, 0, 0x81, 0 } }
	};
	static const char *const parts[] = { "{\"Type\":1,\"From\":\"1\",\"Mess", "age\":\"CONNECTREQUEST", " 6 no sdp\"}" };
	send_frame(FRAME_TEXT, false, parts[0], strlen(parts[0]));
	send_frame(FRAME_PING, true, "echo", 4);
	send_frame(FRAME_CONTINUATION, false, parts[1], strlen(parts[1]));
	send_frame(FRAME_CONTINUATION, true, parts[2], strlen(parts[2]));
	check(wait_texts("CONNECTERROR 6 13", 1), "text in parts");
	int pongs = atomic_load(&service.pongs);
	check(pongs == 1, "pong");

	static const char start_of_large[] = "{\"Type\":1,\"From\":\"1\",\"Message\":\"CONNECTREQUEST 7 no sdp\"";
	char *large = (char *)malloc(NN_WS_MAX_MESSAGE);
	memset(large, ' ', NN_WS_MAX_MESSAGE);
	memcpy(large, start_of_large, sizeof(start_of_large) - 1);
	large[NN_WS_MAX_MESSAGE - 1] = '}';
	send_frame(FRAME_TEXT, true, large, NN_WS_MAX_MESSAGE);
	check(wait_texts("CONNECTERROR 7 13", 1), "largest text");
	free(large);

	static const char *const useless[] = { "", "{", "[]", "{\"Type\":\"1\"}", "{\"Type\":99}", "{\"Type\":1}", "{\"Type\":2,\"From\":\"1\",\"Message\":\"{}\"}", "{\"Type\":2,\"From\":\"Server\",\"Message\":\"{}\"}", "{\"Type\":1,\"From\":\"\\\"/../\",\"Message\":\"CONNECTREQUEST 8 v=0\"}" };
	for (size_t i = 0; i < sizeof(useless) / sizeof(useless[0]); ++i) {
		send_frame(FRAME_TEXT, true, useless[i], strlen(useless[i]));
	}
	int pings = count_texts("{\"Type\":0}");
	check(wait_texts("{\"Type\":0}", pings + 3) && nn_signaling_status(server) == NN_SIGNALING_CONNECTED, "useless texts");

	for (size_t i = 0; i < sizeof(broken) / sizeof(broken[0]); ++i) {
		send_bytes(broken[i].bytes, broken[i].len);
		check(wait_status(NN_SIGNALING_DISCONNECTED) && connect_to_service(), broken[i].name);
	}
	send_frame(FRAME_CLOSE, true, "", 0);
	check(wait_status(NN_SIGNALING_DISCONNECTED) && connect_to_service(), "closed by the service");
	atomic_store(&service.silent, true);
	check(wait_status(NN_SIGNALING_DISCONNECTED), "service that went silent");
	atomic_store(&service.silent, false);
}

static void test_rpc(void)
{
	service.rpc = true;
	check(connect_to_service() && !strncmp(service.request, "GET /ws/v1.0/messaging/connect HTTP/1.1\r\n", 41), "connect with json-rpc");
	check(wait_texts("\"Signaling_TurnAuth_v1_0\"", 1) && wait_texts("\"System_Ping_v1_0\"", 2), "requests after connecting");
	send_text(format("{\"jsonrpc\":\"2.0\",\"id\":\"abc-1\",\"method\":\"System_Pong_v1_0\",\"params\":{}}", "", ""));
	check(wait_texts("{\"jsonrpc\":\"2.0\",\"id\":\"abc-1\",\"result\":null}", 1), "answer to a request of the service");
	test_join();
	check(wait_texts("\"toPlayerId\":\"" PLAYER_UUID "\"", 3), "who the answers are for");
	check(wait_texts("Signaling_DeliveryNotification_V1_0", service.next_id) && wait_texts("\"id\":\"s-", service.next_id), "every signal is confirmed");
}

static NetherNetResult join_host(NetherNet *client, const char *token, int timeout_ms, uint64_t *id)
{
	NetherNetSignalingConfig signaling = { NN_SIGNALING_JSON_RPC, URL, token, NULL, 200 };
	NetherNetClientConfig cfg = {0};
	char fingerprint[96] = {0};
	cfg.signaling = &signaling;
	cfg.server_network_id = HOST;
	cfg.timeout_ms = timeout_ms;
	NetherNetResult r = nn_client_connect(client, &cfg, id, fingerprint, sizeof(fingerprint));
	check(r != NN_SUCCESS || strlen(fingerprint) == 95, "key of the host");
	return r;
}

static void test_filter(void)
{
	unsigned char p[] = { 0x01, 0x11, 0, 8, 0x21, 0x12, 0xA4, 0x42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 0, 9, 0, 4, 0, 0, 4, 1 };
	check(nn_juice_is_binding_401(p, sizeof(p)), "401 to a check is dropped");
	p[27] = 38;
	check(!nn_juice_is_binding_401(p, sizeof(p)), "another error stays");
	p[26] = 5;
	p[27] = 1;
	check(!nn_juice_is_binding_401(p, sizeof(p)), "501 stays");
	p[26] = 4;
	p[1] = 0x13;
	check(!nn_juice_is_binding_401(p, sizeof(p)), "401 of a relay login stays");
	p[1] = 0x01;
	check(!nn_juice_is_binding_401(p, sizeof(p)), "success stays");
	p[1] = 0x11;
	bool cut = false;
	for (int len = 0; len < (int)sizeof(p); ++len) {
		cut |= nn_juice_is_binding_401(p, len) != 0;
	}
	check(!cut, "packet cut short");
}

static void test_shared_port(NetherNet *client)
{
	NetherNetEvent ev;
	uint64_t id = 0;
	bool lost = false;
	atomic_store(&service.host, HOST_SHARES_PORT);
	if (check(join_host(client, "MCToken test", 10000, &id) == NN_SUCCESS, "join a host that shares its port")) {
		int joined = atomic_load(&shared_port.answers);
		for (uint64_t end = nn_now_ms() + 25000; nn_now_ms() < end && !lost && atomic_load(&shared_port.answers) < joined + 3;) {
			nn_update_cycle(client);
			while (nn_poll_event(client, &ev)) {
				lost |= ev.type == NN_EVENT_DISCONNECTED && ev.connection_id == id;
				nn_free_event(&ev);
			}
			nn_thread_sleep_ms(5);
		}
		int answers = atomic_load(&shared_port.answers);
		check(!lost && answers >= joined + 3, "stay connected through the checks after it");
		check(nn_send(client, id, "still", 5, NN_CHANNEL_RELIABLE) == NN_SUCCESS && wait_event(NN_EVENT_DATA, &ev), "data after the checks");
		nn_free_event(&ev);
		nn_disconnect(client, id);
		nn_update_cycle(client);
		wait_event(NN_EVENT_DISCONNECTED, &ev);
	}
	if (shared_port.port) {
		atomic_store(&shared_port.stop, true);
		nn_thread_join(shared_port.thread);
	}
}

static void test_client(void)
{
	NetherNet *client = (NetherNet *)calloc(1, sizeof(NetherNet));
	NetherNetEvent ev;
	uint64_t id = 0;
	check(nn_peer_init(client) == NN_SUCCESS, "client init");
	service.rpc = true;
	atomic_store(&service.host, HOST_ANSWERS);
	if (check(join_host(client, "MCToken test", 10000, &id) == NN_SUCCESS, "client joins through the service")) {
		check(count_texts("\"toPlayerId\":\"" HOST "\"") > 0, "who the offer is for");
		check(nn_send(client, id, "hello", 5, NN_CHANNEL_RELIABLE) == NN_SUCCESS, "client sends");
		if (check(wait_event(NN_EVENT_DATA, &ev), "data from the client")) {
			check(ev.len == 5 && !memcmp(ev.data, "hello", 5), "content of the client's data");
			nn_free_event(&ev);
		}
		nn_disconnect(client, id);
		nn_update_cycle(client);
		check(wait_event(NN_EVENT_DISCONNECTED, &ev), "client leaves");
	}
	test_shared_port(client);
	atomic_store(&service.host, HOST_REFUSES);
	check(join_host(client, "MCToken test", 10000, &id) == NN_SERVER_REJECTED, "host that refuses");
	check(join_host(client, "MCToken bad", 10000, &id) == NN_SIGNALING_FAIL, "client with a bad token");
	atomic_store(&service.host, HOST_SILENT);
	uint64_t start = nn_now_ms();
	check(join_host(client, "MCToken test", 1000, &id) == NN_TIMEOUT && nn_now_ms() - start < 3000, "host that never answers");
	atomic_store(&service.host, HOST_NONE);
	service.rpc = false;
	nn_destroy(client);
	free(client);
}

static void test_stop(void)
{
	int closes = atomic_load(&service.closes);
	atomic_store(&service.slow, true);
	send_text(format("{\"jsonrpc\":\"2.0\",\"id\":#,\"result\":#}", "9999", "null"));
	nn_signaling_stop(server);
	check(nn_signaling_status(server) == NN_SIGNALING_OFF, "stop");
	for (uint64_t end = nn_now_ms() + 2000; nn_now_ms() < end && atomic_load(&service.closes) == closes;) {
		nn_thread_sleep_ms(2);
	}
	int closes_after = atomic_load(&service.closes);
	check(closes_after == closes + 1, "the service gets the goodbye");
	atomic_store(&service.slow, false);
}

int main(void)
{
	server = (NetherNet *)calloc(1, sizeof(NetherNet));
	server->operator_key_path = "xbox_test_operator.pem";
	server->operator_domain = "xbox.test";
	server->allow_unauthenticated = true;
	check(nn_peer_init(server) == NN_SUCCESS, "init");
	check(service_start(), "service start");
	test_start();
	test_join();
	test_frames();
	test_rpc();
	test_stop();
	int unmasked = atomic_load(&service.unmasked);
	check(!unmasked, "masked frames");
	test_filter();
	test_client();
	check(connect_to_service(), "connect again");
	nn_destroy(server);
	free(server);
	service_stop();
	return finish();
}
