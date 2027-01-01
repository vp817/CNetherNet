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
#include "nethernet/nn_crypto.h"
#include "nethernet/nn_http.h"
#include "signal_client.h"
#include "nethernet/nn_lan.h"
#if !defined(_WIN32) && !defined(__WIN32__) && !defined(_WIN64)
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#define closesocket close
#endif

#define PORT 19191
#define HEADER_SIZE 20
#define CLIENT_ID 0x1122334455667788ULL

typedef struct
{
	uint8_t data[4096];
	size_t len;
	uint16_t id;
	uint64_t sender;
} Packet;

typedef struct
{
	NnLan *lan;
	NnLanPeer server;
	SignalClient client;
} LanClient;

static const char request_packet[] = "03c5f83a7013c55ed8c852004246fe4a233e1cc28fc91143889c7fb728054451cd68cd08bf3d655f5b110d5ec2aada22ff0f8709e13bf6858e2051c321db615e";
static const char server_data[] = "07034c616ea22207312e32362e373005576f726c6406ac02040000010120";

static nn_socket_t raw;
static NetherNet *server;

static size_t from_hex(const char *hex, uint8_t *out)
{
	size_t n = strlen(hex) / 2;
	for (size_t i = 0; i < n; ++i) {
		char pair[3] = { hex[i * 2], hex[i * 2 + 1], '\0' };
		out[i] = (uint8_t)strtoul(pair, NULL, 16);
	}
	return n;
}

static void put(Packet *p, uint64_t value, size_t size)
{
	for (size_t i = 0; i < size; ++i) {
		p->data[p->len++] = (uint8_t)(value >> (i * 8));
	}
}

static uint64_t take(const Packet *p, size_t at, size_t size)
{
	uint64_t value = 0;
	for (size_t i = 0; i < size; ++i) {
		value |= (uint64_t)p->data[at + i] << (i * 8);
	}
	return value;
}

static void put_header(Packet *p, NnLanPacketId id, size_t body, uint64_t version)
{
	put(p, HEADER_SIZE + body, 2);
	put(p, id, 2);
	put(p, CLIENT_ID, 8);
	put(p, version, 8);
}

static void put_message(Packet *p, uint64_t to, const char *text, uint64_t version)
{
	put_header(p, NN_LAN_MESSAGE, 12 + strlen(text), version);
	put(p, to, 8);
	put(p, strlen(text), 4);
	memcpy(p->data + p->len, text, strlen(text));
	p->len += strlen(text);
}

static struct sockaddr_in local_address(uint16_t port)
{
	struct sockaddr_in a;
	memset(&a, 0, sizeof(a));
	a.sin_family = AF_INET;
	a.sin_port = htons(port);
	a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	return a;
}

static void send_bytes(const uint8_t *data, size_t len)
{
	struct sockaddr_in a = local_address(PORT);
	sendto(raw, (const char *)data, (int)len, 0, (struct sockaddr *)&a, sizeof(a));
}

static void send_packet(const Packet *p)
{
	uint8_t sealed[5000];
	send_bytes(sealed, nn_lan_seal(p->data, p->len, sealed, sizeof(sealed)));
}

static bool receive(Packet *p, int timeout_ms)
{
	uint8_t sealed[5000];
#if defined(_WIN32) || defined(__WIN32__) || defined(_WIN64)
	DWORD timeout = (DWORD)timeout_ms;
#else
	struct timeval timeout = { timeout_ms / 1000, timeout_ms % 1000 * 1000 };
#endif
	setsockopt(raw, SOL_SOCKET, SO_RCVTIMEO, (const char *)&timeout, sizeof(timeout));
	int n = (int)recv(raw, (char *)sealed, (int)sizeof(sealed), 0);
	uint8_t plain[5000];
	size_t len = n > 0 ? nn_lan_unseal(sealed, (size_t)n, plain, sizeof(plain)) : 0;
	if (len < HEADER_SIZE || len > sizeof(p->data)) {
		return false;
	}
	memcpy(p->data, plain, len);
	p->len = len;
	p->id = (uint16_t)take(p, 2, 2);
	p->sender = take(p, 4, 8);
	return true;
}

static uint64_t discover(Packet *response)
{
	uint8_t request[64];
	send_bytes(request, from_hex(request_packet, request));
	return receive(response, 3000) && response->id == NN_LAN_RESPONSE ? response->sender : 0;
}

static void test_sealing(void)
{
	uint8_t packet[64], plain[64], sealed[64];
	size_t len = from_hex(request_packet, packet), plain_len = nn_lan_unseal(packet, len, plain, sizeof(plain));
	Packet expected = {0};
	put_header(&expected, NN_LAN_REQUEST, 0, NN_LAN_VERSION);
	check(plain_len == HEADER_SIZE && !memcmp(plain, expected.data, HEADER_SIZE), "open a packet of go-nethernet");
	check(nn_lan_seal(plain, plain_len, sealed, sizeof(sealed)) == len && !memcmp(sealed, packet, len), "seal the same packet");
	check(!nn_lan_seal(plain, plain_len, sealed, len - 1), "no room to seal");
	bool refused = true;
	for (size_t i = 0; i < len; ++i) {
		packet[i] ^= 1;
		refused = refused && !nn_lan_unseal(packet, len, plain, sizeof(plain));
		packet[i] ^= 1;
		refused = refused && !nn_lan_unseal(packet, i, plain, sizeof(plain));
	}
	check(refused, "changed and cut packets");
}

static void test_discovery(void)
{
	Packet p;
	uint8_t expected[64], data[512];
	size_t expected_len = from_hex(server_data, expected);
	char hex[1024] = "";
	uint64_t id = discover(&p);
	check(id != 0, "answer to a request");
	size_t len = (size_t)take(&p, HEADER_SIZE, 4);
	if (check(len == p.len - HEADER_SIZE - 4 && len < sizeof(hex) && take(&p, 0, 2) == p.len, "length of the answer")) {
		memcpy(hex, p.data + HEADER_SIZE + 4, len);
		size_t data_len = from_hex(hex, data);
		check(data_len == expected_len + 33 && !memcmp(data, expected, expected_len) && data[data_len - 1] == 8, "server data");
	}
	nn_set_server_information(server, "{\"name\":\"Lan\",\"players\":4}");
	check(discover(&p) == id && take(&p, HEADER_SIZE, 4) < len, "changed server data");
	nn_set_server_information(server, "{\"name\":\"\\u00fc\\\"\"}");
	check(discover(&p) == id && !memcmp(p.data + HEADER_SIZE + 4, "0703c3bc2200", 12), "escaped server name");
}

static void test_garbage(void)
{
	uint8_t junk[600];
	for (int i = 0; i < 300; ++i) {
		size_t len = (size_t)rand() % sizeof(junk);
		for (size_t k = 0; k < len; ++k) {
			junk[k] = (uint8_t)rand();
		}
		send_bytes(junk, len);
	}
	for (int i = 0; i < 500; ++i) {
		Packet p = {0};
		put_header(&p, (NnLanPacketId)(i % 7), 0, NN_LAN_VERSION);
		size_t len = (size_t)rand() % 80;
		for (size_t k = 0; k < len; ++k) {
			put(&p, (uint64_t)rand(), 1);
		}
		p.len -= p.len > 30 ? 0 : (size_t)rand() % p.len;
		if (i % 7 != NN_LAN_REQUEST) {
			send_packet(&p);
		}
	}
	Packet p;
	while (receive(&p, 200)) {
		continue;
	}
	check(discover(&p) != 0, "still answering after garbage");
}

static void test_reliable(void)
{
	Packet p, in, answer = {0};
	uint64_t id = discover(&p);
	int acknowledgements = 0, answers = 0;
	in.len = 0;
	put_header(&in, NN_LAN_RELIABLE, 24 + 32 + 24, NN_LAN_VERSION);
	put(&in, id, 8);
	put(&in, 77, 8);
	put(&in, 5, 8);
	put_message(&in, id, "CONNECTREQUEST 9 not a sdp", NN_LAN_VERSION);
	send_packet(&in);
	send_packet(&in);
	send_packet(&in);
	uint64_t start = nn_now_ms();
	while (receive(&p, 700)) {
		if (p.id == NN_LAN_ACKNOWLEDGEMENT) {
			acknowledgements += take(&p, HEADER_SIZE, 8) == CLIENT_ID && take(&p, HEADER_SIZE + 8, 8) == 77 && take(&p, HEADER_SIZE + 16, 8) == 5;
		} else if (p.id == NN_LAN_RELIABLE) {
			answers += !answer.len || (answer.len == p.len && !memcmp(answer.data, p.data, p.len));
			answer = p;
		}
	}
	uint64_t took = nn_now_ms() - start;
	check(acknowledgements == 3, "every copy is acknowledged");
	check(answers == 8, "one answer, sent again until it is acknowledged");
	check(took > 2500 && took < 6000, "time between the copies");
	const char *text = (const char *)answer.data + HEADER_SIZE + 24 + 32;
	check(answer.len == HEADER_SIZE + 24 + 32 + 17 && !memcmp(text, "CONNECTERROR 9 13", 17), "refused sdp");

	in.data[HEADER_SIZE + 16] = 6;
	send_packet(&in);
	bool acknowledged = false;
	answers = 0;
	while (receive(&p, 700)) {
		if (p.id != NN_LAN_RELIABLE) {
			continue;
		}
		++answers;
		if (!acknowledged) {
			Packet ack = {0};
			put_header(&ack, NN_LAN_ACKNOWLEDGEMENT, 24, NN_LAN_VERSION);
			put(&ack, id, 8);
			put(&ack, take(&p, HEADER_SIZE + 8, 8), 8);
			put(&ack, take(&p, HEADER_SIZE + 16, 8), 8);
			send_packet(&ack);
			acknowledged = true;
		}
	}
	check(answers == 1, "nothing is sent again after the acknowledgement");
}

static void test_old_peer(void)
{
	Packet p, in = {0};
	uint64_t id = discover(&p);
	put_message(&in, id, "CONNECTREQUEST 10 not a sdp", 0);
	send_packet(&in);
	int messages = 0, others = 0;
	while (receive(&p, 700)) {
		*(p.id == NN_LAN_MESSAGE ? &messages : &others) += 1;
	}
	check(messages == 1 && !others, "older games get one plain message");

	in.len = 0;
	put_message(&in, id, "Ping", 0);
	send_packet(&in);
	in.len = 0;
	put_message(&in, id + 1, "CONNECTREQUEST 11 not a sdp", 0);
	send_packet(&in);
	check(!receive(&p, 300), "a ping and a message for somebody else");
}

static void test_rate_limit(void)
{
	uint8_t request[64];
	size_t len = from_hex(request_packet, request);
	int answers = 0;
	Packet p;
	for (int i = 0; i < 2000; ++i) {
		send_bytes(request, len);
	}
	while (receive(&p, 300)) {
		++answers;
	}
	check(answers > 0 && answers <= NN_LAN_BURST + NN_LAN_PER_SEC, "requests from one address are limited");
}

static void lan_client_send(void *arg, const char *signal)
{
	LanClient *c = (LanClient *)arg;
	nn_lan_send(c->lan, &c->server, signal);
}

static bool lan_client_request(void *arg, const nn_addr *from)
{
	(void)arg, (void)from;
	return false;
}

static void lan_client_signal(void *arg, const NnLanPeer *from, nn_str signal)
{
	(void)from;
	signal_client_receive(&((LanClient *)arg)->client, signal);
}

static bool wait_event(LanClient *c, NetherNetEventType type, NetherNetEvent *ev)
{
	const NnLanHandler handler = { lan_client_request, lan_client_signal, c };
	for (uint64_t end = nn_now_ms() + 10000; nn_now_ms() < end;) {
		nn_lan_poll(c->lan, &handler);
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
	LanClient c = {0};
	NetherNetEvent ev;
	Packet p;
	c.lan = nn_lan_open(0);
	c.server.id = discover(&p);
	c.server.version = NN_LAN_VERSION;
	c.server.addr.ip[0] = 127;
	c.server.addr.ip[3] = 1;
	c.server.addr.port = PORT;
	c.client.send = lan_client_send;
	c.client.arg = &c;
	c.client.id = 18446744073709551615ULL;
	check(signal_client_offer(&c.client), "offer");
	if (!check(wait_event(&c, NN_EVENT_CONNECTED, &ev), "join over lan discovery")) {
		return;
	}
	uint64_t id = ev.connection_id;
	check(!ev.identity.xid[0] && !strncmp(ev.remote_address, "127.0.0.1:", 10), "who joined");
	int answers = atomic_load(&c.client.answers), candidates = atomic_load(&c.client.candidates), received = 0;
	check(answers == 1 && candidates > 0, "one answer and its candidates");
	rtcSendMessage(c.client.reliable, "\0hello", 6);
	if (check(wait_event(&c, NN_EVENT_DATA, &ev), "data from the player")) {
		check(ev.connection_id == id && ev.len == 5 && !memcmp(ev.data, "hello", 5), "content of the data");
		nn_free_event(&ev);
	}
	nn_send(server, id, "world", 5, NN_CHANNEL_RELIABLE);
	for (int i = 0; i < 500 && !received; ++i) {
		nn_thread_sleep_ms(10);
		received = atomic_load(&c.client.received_len);
	}
	check(received == 5 && !memcmp(c.client.received, "world", 5), "data to the player");
	signal_client_send(&c.client, NN_SIGNAL_CONNECT_ERROR, "1");
	check(wait_event(&c, NN_EVENT_DISCONNECTED, &ev) && ev.connection_id == id, "player who gives up");
	signal_client_close(&c.client);
	nn_lan_free(c.lan);
}

static bool expect_error(uint64_t to, const char *offer, const char *expected)
{
	Packet p, in = {0};
	put_message(&in, to, offer, 0);
	send_packet(&in);
	return receive(&p, 3000) && p.id == NN_LAN_MESSAGE && p.len == HEADER_SIZE + 12 + strlen(expected) && !memcmp(p.data + HEADER_SIZE + 12, expected, strlen(expected));
}

static void test_refused(void)
{
	static const char *const banned[] = { "127.0.0.1" };
	static const char self_signed[] = "eyJhbGciOiJFUzM4NCJ9.eyJjcGsiOiIifQ.eHh4";
	Packet p;
	char offer[4096];
	uint64_t id = discover(&p);
	EVP_PKEY *key = EVP_EC_gen("P-384");
	char *identity = nn_build_identity_envelope(key, "{}", 2, self_signed, "self");
	snprintf(offer, sizeof(offer), "CONNECTREQUEST 13 v=0\r\na=identity:%s\r\n", identity);
	check(expect_error(id, offer, "CONNECTERROR 13 13"), "self signed identity gets as far as the sdp");
	server->allow_unauthenticated = false;
	check(expect_error(id, offer, "CONNECTERROR 13 37"), "self signed identity where an account is needed");
	check(expect_error(id, "CONNECTREQUEST 13 v=0", "CONNECTERROR 13 37"), "no identity where an account is needed");
	server->allow_unauthenticated = true;
	free(identity);
	EVP_PKEY_free(key);
	nn_acl_set(server, NN_ACL_BANNED_IPS, banned, 1);
	nn_acl_set_policy(server, true, false, false);
	check(expect_error(id, "CONNECTREQUEST 12 v=0", "CONNECTERROR 12 37"), "banned address");
	nn_acl_set_policy(server, false, false, false);
}

int main(void)
{
	server = (NetherNet *)calloc(1, sizeof(NetherNet));
	server->operator_key_path = "lan_test_operator.pem";
	server->operator_domain = "lan.test";
	server->allow_unauthenticated = true;
	server->server_information = "{\"name\":\"Lan\",\"protocol\":2193,\"version\":\"1.26.70\",\"level\":\"World\",\"players\":3,\"maxPlayers\":150,\"gameType\":2}";
	check(nn_lan_start(server, PORT) == NN_NOT_INITIALIZED, "start without init");
	check(nn_peer_init(server) == NN_SUCCESS, "init");
	check(nn_lan_start(server, PORT) == NN_NOT_INITIALIZED, "start before the server");
	check(nn_startup(server, "http://127.0.0.1:19190") == NN_SUCCESS, "server start");

	raw = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
	struct sockaddr_in a = local_address(PORT);
	check(!bind(raw, (struct sockaddr *)&a, sizeof(a)), "take the port");
	check(nn_lan_start(server, PORT) == NN_LISTEN_FAIL, "start on a used port");
	closesocket(raw);
	raw = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
	a.sin_port = 0;
	bind(raw, (struct sockaddr *)&a, sizeof(a));

	check(nn_lan_start(server, PORT) == NN_SUCCESS, "start");
	check(nn_lan_start(server, PORT) == NN_ALREADY_INITIALIZED, "start twice");
	test_sealing();
	test_discovery();
	test_garbage();
	test_old_peer();
	test_join();
	test_refused();
	test_reliable();
	test_rate_limit();

	nn_lan_stop(server);
	Packet p;
	check(!discover(&p), "stopped");
	check(nn_lan_start(server, PORT) == NN_SUCCESS && discover(&p), "start again");
	closesocket(raw);
	nn_destroy(server);
	free(server);
	return finish();
}
