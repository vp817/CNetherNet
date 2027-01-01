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

#include "nn_lan.h"
#include "nn_http.h"
#include "nn_internal.h"
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <stdlib.h>
#include <string.h>
#if defined(_WIN32) || defined(__WIN32__) || defined(_WIN64)
#include <ws2tcpip.h>
#define NN_BAD_SOCKET INVALID_SOCKET
#define nn_closesocket closesocket
#else
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#define NN_BAD_SOCKET -1
#define nn_closesocket close
#endif

#define NN_LAN_KEY_SEED 0xdeadbeefULL
#define NN_LAN_KEY_SIZE 32
#define NN_LAN_MAC_SIZE 32
#define NN_LAN_BLOCK_SIZE 16
#define NN_LAN_HEADER_SIZE 20
#define NN_LAN_MESSAGE_HEADER_SIZE 32
#define NN_LAN_MAX_DECLARED_TEXT 1140
#define NN_LAN_SERVER_DATA_VERSION 7
#define NN_LAN_CONNECTION_TYPE 4
#define NN_LAN_WORLD_NONCE_SIZE 16
#define NN_LAN_MAX_STRING 256
#define NN_LAN_MAX_SERVER_DATA 1024
#define NN_LAN_MAX_PACKETS_PER_POLL 64
#define NN_LAN_MAX_OUTGOING 1024
#define NN_LAN_MAX_SEEN 1024
#define NN_LAN_SEEN_LIFETIME_MS 15000

typedef struct
{
	uint8_t *data;
	size_t len;
	size_t cap;
	bool failed;
} Writer;

typedef struct
{
	const uint8_t *data;
	size_t len;
	bool failed;
} Reader;

typedef struct
{
	uint16_t id;
	uint64_t sender;
	uint64_t version;
} Header;

typedef struct _Outgoing
{
	struct _Outgoing *next;
	nn_addr to;
	uint64_t peer;
	uint64_t sequence;
	uint64_t next_ms;
	size_t sent;
	size_t len;
} Outgoing;

typedef struct
{
	uint64_t peer;
	uint64_t nonce;
	uint64_t sequence;
	uint64_t time_ms;
} Seen;

struct NnLan
{
	nn_socket_t fd;
	uint64_t id;
	uint64_t nonce;
	uint64_t sequence;
	char world_nonce[NN_LAN_WORLD_NONCE_SIZE * 2 + 1];
	uint8_t *response;
	size_t response_len;
	Outgoing *outgoing;
	size_t outgoing_count;
	Seen seen[NN_LAN_MAX_SEEN];
	size_t seen_next;
	uint8_t packet[NN_LAN_MAX_PACKET];
	uint8_t payload[NN_LAN_MAX_PACKET];
};

static const uint16_t resend_delays_ms[] = { 100, 200, 400, 500, 500, 500, 500 };

static void put(Writer *w, const void *data, size_t len)
{
	if (w->failed || len > w->cap - w->len) {
		w->failed = true;
		return;
	}
	memcpy(w->data + w->len, data, len);
	w->len += len;
}

static void put_int(Writer *w, uint64_t value, size_t size)
{
	uint8_t bytes[8];
	for (size_t i = 0; i < size; ++i) {
		bytes[i] = (uint8_t)(value >> (i * 8));
	}
	put(w, bytes, size);
}

static void put_varuint(Writer *w, uint32_t value)
{
	while (value >= 0x80) {
		put_int(w, (value & 0x7f) | 0x80, 1);
		value >>= 7;
	}
	put_int(w, value, 1);
}

static void put_varint(Writer *w, int32_t value)
{
	put_varuint(w, ((uint32_t)value << 1) ^ (value < 0 ? UINT32_MAX : 0));
}

static void put_string(Writer *w, const char *text)
{
	size_t len = text ? strlen(text) : 0;
	if (len > NN_LAN_MAX_STRING) {
		len = NN_LAN_MAX_STRING;
		while (len && ((uint8_t)text[len] & 0xc0) == 0x80) {
			--len;
		}
	}
	put_varuint(w, (uint32_t)len);
	if (len) {
		put(w, text, len);
	}
}

static void put_hex(Writer *w, const uint8_t *data, size_t len)
{
	static const char digits[] = "0123456789abcdef";
	for (size_t i = 0; i < len; ++i) {
		const char pair[2] = { digits[data[i] >> 4], digits[data[i] & 15] };
		put(w, pair, sizeof(pair));
	}
}

static uint64_t take_int(Reader *r, size_t size)
{
	uint64_t value = 0;
	if (r->failed || r->len < size) {
		r->failed = true;
		return 0;
	}
	for (size_t i = 0; i < size; ++i) {
		value |= (uint64_t)r->data[i] << (i * 8);
	}
	r->data += size;
	r->len -= size;
	return value;
}

static bool lan_key(uint8_t key[NN_LAN_KEY_SIZE])
{
	uint8_t seed[8];
	Writer w = { seed, 0, sizeof(seed), false };
	put_int(&w, NN_LAN_KEY_SEED, sizeof(seed));
	return EVP_Digest(seed, sizeof(seed), key, NULL, EVP_sha256(), NULL) == 1;
}

size_t nn_lan_seal(const uint8_t *payload, size_t len, uint8_t *out, size_t cap)
{
	uint8_t key[NN_LAN_KEY_SIZE];
	int n = 0, last = 0;
	if (len > NN_LAN_MAX_PACKET || cap < NN_LAN_MAC_SIZE + (len / NN_LAN_BLOCK_SIZE + 1) * NN_LAN_BLOCK_SIZE || !lan_key(key)) {
		return 0;
	}
	EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
	bool ok = ctx && HMAC(EVP_sha256(), key, sizeof(key), payload, len, out, NULL)
		&& EVP_EncryptInit_ex(ctx, EVP_aes_256_ecb(), NULL, key, NULL) == 1
		&& EVP_EncryptUpdate(ctx, out + NN_LAN_MAC_SIZE, &n, payload, (int)len) == 1
		&& EVP_EncryptFinal_ex(ctx, out + NN_LAN_MAC_SIZE + n, &last) == 1;
	EVP_CIPHER_CTX_free(ctx);
	return ok ? NN_LAN_MAC_SIZE + (size_t)n + (size_t)last : 0;
}

size_t nn_lan_unseal(const uint8_t *packet, size_t len, uint8_t *out, size_t cap)
{
	uint8_t key[NN_LAN_KEY_SIZE], mac[NN_LAN_MAC_SIZE];
	int n = 0, last = 0;
	if (len <= NN_LAN_MAC_SIZE || len > NN_LAN_MAX_PACKET || (len - NN_LAN_MAC_SIZE) % NN_LAN_BLOCK_SIZE || cap < len || !lan_key(key)) {
		return 0;
	}
	EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
	bool ok = ctx && EVP_DecryptInit_ex(ctx, EVP_aes_256_ecb(), NULL, key, NULL) == 1
		&& EVP_DecryptUpdate(ctx, out, &n, packet + NN_LAN_MAC_SIZE, (int)(len - NN_LAN_MAC_SIZE)) == 1
		&& EVP_DecryptFinal_ex(ctx, out + n, &last) == 1
		&& HMAC(EVP_sha256(), key, sizeof(key), out, (size_t)n + (size_t)last, mac, NULL)
		&& !CRYPTO_memcmp(mac, packet, sizeof(mac));
	EVP_CIPHER_CTX_free(ctx);
	return ok ? (size_t)n + (size_t)last : 0;
}

static void put_header(Writer *w, const NnLan *lan, NnLanPacketId id, size_t body_len)
{
	put_int(w, NN_LAN_HEADER_SIZE + body_len, 2);
	put_int(w, id, 2);
	put_int(w, lan->id, 8);
	put_int(w, NN_LAN_VERSION, 8);
}

static void put_message(Writer *w, const NnLan *lan, uint64_t recipient, const char *text)
{
	size_t len = strlen(text), declared = len < NN_LAN_MAX_DECLARED_TEXT ? len : NN_LAN_MAX_DECLARED_TEXT;
	put_header(w, lan, NN_LAN_MESSAGE, NN_LAN_MESSAGE_HEADER_SIZE - NN_LAN_HEADER_SIZE + declared);
	put_int(w, recipient, 8);
	put_int(w, declared, 4);
	put(w, text, len);
}

static bool take_header(Reader *r, Header *header)
{
	size_t total = r->len, declared = (size_t)take_int(r, 2);
	header->id = (uint16_t)take_int(r, 2);
	header->sender = take_int(r, 8);
	header->version = take_int(r, 8);
	return !r->failed && declared <= total;
}

static bool send_packet(NnLan *lan, const nn_addr *to, const uint8_t *packet, size_t len)
{
	struct sockaddr_in a;
	memset(&a, 0, sizeof(a));
	a.sin_family = AF_INET;
	a.sin_port = htons(to->port);
	memcpy(&a.sin_addr, to->ip, 4);
	return len && sendto(lan->fd, (const char *)packet, (int)len, 0, (const struct sockaddr *)&a, sizeof(a)) == (int)len;
}

static bool send_payload(NnLan *lan, const nn_addr *to, const Writer *w)
{
	uint8_t packet[256];
	return !w->failed && send_packet(lan, to, packet, nn_lan_seal(w->data, w->len, packet, sizeof(packet)));
}

static bool open_socket(NnLan *lan, uint16_t port)
{
	struct sockaddr_in a;
	memset(&a, 0, sizeof(a));
	a.sin_family = AF_INET;
	a.sin_port = htons(port);
	lan->fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
	if (lan->fd == NN_BAD_SOCKET) {
		return false;
	}
#if defined(_WIN32) || defined(__WIN32__) || defined(_WIN64)
	int exclusive = 1;
	u_long nonblocking = 1;
	setsockopt(lan->fd, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&exclusive, sizeof(exclusive));
	SetHandleInformation((HANDLE)lan->fd, HANDLE_FLAG_INHERIT, 0);
	ioctlsocket(lan->fd, FIONBIO, &nonblocking);
#else
	fcntl(lan->fd, F_SETFD, FD_CLOEXEC);
	fcntl(lan->fd, F_SETFL, fcntl(lan->fd, F_GETFL, 0) | O_NONBLOCK);
#endif
	return !bind(lan->fd, (struct sockaddr *)&a, sizeof(a));
}

static bool random_ids(NnLan *lan)
{
	uint8_t world[NN_LAN_WORLD_NONCE_SIZE];
	Writer w = { (uint8_t *)lan->world_nonce, 0, sizeof(lan->world_nonce) - 1, false };
	if (RAND_bytes((unsigned char *)&lan->id, sizeof(lan->id)) != 1 || RAND_bytes((unsigned char *)&lan->nonce, sizeof(lan->nonce)) != 1 || RAND_bytes(world, sizeof(world)) != 1) {
		return false;
	}
	put_hex(&w, world, sizeof(world));
	return true;
}

NnLan *nn_lan_open(uint16_t port)
{
	NnLan *lan = (NnLan *)calloc(1, sizeof(NnLan));
	if (lan && (!open_socket(lan, port) || !random_ids(lan))) {
		nn_trace("lan discovery: unable to use udp port %u", (unsigned)port);
		nn_lan_free(lan);
		lan = NULL;
	}
	return lan;
}

void nn_lan_free(NnLan *lan)
{
	if (!lan) {
		return;
	}
	if (lan->fd != NN_BAD_SOCKET) {
		nn_closesocket(lan->fd);
	}
	while (lan->outgoing) {
		Outgoing *next = lan->outgoing->next;
		free(lan->outgoing);
		lan->outgoing = next;
	}
	free(lan->response);
	free(lan);
}

bool nn_lan_set_server(NnLan *lan, const NnLanServer *server)
{
	uint8_t data[NN_LAN_MAX_SERVER_DATA], payload[NN_LAN_HEADER_SIZE + 4 + sizeof(data) * 2];
	Writer w = { data, 0, sizeof(data), false }, p = { payload, 0, sizeof(payload), false };
	put_int(&w, NN_LAN_SERVER_DATA_VERSION, 1);
	put_string(&w, server->name);
	put_varint(&w, server->protocol);
	put_string(&w, server->version);
	put_string(&w, server->level);
	put_varint(&w, server->players);
	put_varint(&w, server->max_players);
	put_varint(&w, server->game_type);
	put_int(&w, false, 1);
	put_int(&w, false, 1);
	put_int(&w, server->accepts_online_auth, 1);
	put_int(&w, server->accepts_self_signed_auth, 1);
	put_string(&w, lan->world_nonce);
	put_varint(&w, NN_LAN_CONNECTION_TYPE);
	if (w.failed) {
		return false;
	}

	put_header(&p, lan, NN_LAN_RESPONSE, 4 + w.len * 2);
	put_int(&p, w.len * 2, 4);
	put_hex(&p, data, w.len);
	size_t cap = NN_LAN_MAC_SIZE + p.len + NN_LAN_BLOCK_SIZE;
	uint8_t *response = p.failed ? NULL : (uint8_t *)malloc(cap);
	size_t len = response ? nn_lan_seal(payload, p.len, response, cap) : 0;
	if (!len) {
		free(response);
		return false;
	}
	free(lan->response);
	lan->response = response;
	lan->response_len = len;
	return true;
}

static void acknowledge(NnLan *lan, const NnLanPeer *to, uint64_t nonce, uint64_t sequence)
{
	uint8_t payload[64];
	Writer w = { payload, 0, sizeof(payload), false };
	put_header(&w, lan, NN_LAN_ACKNOWLEDGEMENT, 24);
	put_int(&w, to->id, 8);
	put_int(&w, nonce, 8);
	put_int(&w, sequence, 8);
	send_payload(lan, &to->addr, &w);
}

static bool first_time(NnLan *lan, uint64_t peer, uint64_t nonce, uint64_t sequence)
{
	uint64_t now = nn_now_ms();
	for (size_t i = 0; i < NN_LAN_MAX_SEEN; ++i) {
		const Seen *s = &lan->seen[i];
		if (s->sequence == sequence && s->nonce == nonce && s->peer == peer && now - s->time_ms < NN_LAN_SEEN_LIFETIME_MS) {
			return false;
		}
	}
	Seen *s = &lan->seen[lan->seen_next];
	lan->seen_next = (lan->seen_next + 1) % NN_LAN_MAX_SEEN;
	s->peer = peer;
	s->nonce = nonce;
	s->sequence = sequence;
	s->time_ms = now;
	return true;
}

static void drop_outgoing(NnLan *lan, Outgoing **link)
{
	Outgoing *o = *link;
	*link = o->next;
	--lan->outgoing_count;
	free(o);
}

static void handle_message(const NnLan *lan, const NnLanPeer *from, Reader *r, const NnLanHandler *handler)
{
	uint64_t recipient = take_int(r, 8);
	take_int(r, 4);
	nn_str text = nn_str_n((const char *)r->data, r->len);
	if (!r->failed && recipient == lan->id && text.len && text.len <= NN_LAN_MAX_SIGNAL && !nn_str_eq(text, "Ping")) {
		handler->on_signal(handler->arg, from, text);
	}
}

static void handle_reliable(NnLan *lan, const NnLanPeer *from, Reader *r, const NnLanHandler *handler)
{
	uint64_t recipient = take_int(r, 8), nonce = take_int(r, 8), sequence = take_int(r, 8);
	Header inner;
	if (r->failed || recipient != lan->id || !from->version || !sequence || !take_header(r, &inner) || inner.id != NN_LAN_MESSAGE || inner.sender != from->id) {
		return;
	}
	acknowledge(lan, from, nonce, sequence);
	if (first_time(lan, from->id, nonce, sequence)) {
		handle_message(lan, from, r, handler);
	}
}

static void handle_acknowledgement(NnLan *lan, const NnLanPeer *from, Reader *r)
{
	uint64_t recipient = take_int(r, 8), nonce = take_int(r, 8), sequence = take_int(r, 8);
	if (r->failed || recipient != lan->id || nonce != lan->nonce) {
		return;
	}
	for (Outgoing **link = &lan->outgoing; *link; link = &(*link)->next) {
		if ((*link)->sequence == sequence && (*link)->peer == from->id) {
			drop_outgoing(lan, link);
			return;
		}
	}
}

static void handle_packet(NnLan *lan, const nn_addr *addr, size_t len, const NnLanHandler *handler)
{
	Reader r = { lan->payload, nn_lan_unseal(lan->packet, len, lan->payload, sizeof(lan->payload)), false };
	Header header;
	if (!take_header(&r, &header) || header.sender == lan->id) {
		return;
	}
	NnLanPeer from = { header.sender, header.version, *addr };
	switch (header.id) {
		case NN_LAN_REQUEST:
			if (lan->response && handler->on_request(handler->arg, addr)) {
				send_packet(lan, addr, lan->response, lan->response_len);
			}
			break;
		case NN_LAN_MESSAGE:
			handle_message(lan, &from, &r, handler);
			break;
		case NN_LAN_RELIABLE:
			handle_reliable(lan, &from, &r, handler);
			break;
		case NN_LAN_ACKNOWLEDGEMENT:
			handle_acknowledgement(lan, &from, &r);
			break;
		default:
			break;
	}
}

static void resend(NnLan *lan)
{
	const size_t max_sends = sizeof(resend_delays_ms) / sizeof(resend_delays_ms[0]);
	uint64_t now = nn_now_ms();
	Outgoing **link = &lan->outgoing;
	while (*link) {
		Outgoing *o = *link;
		if (now >= o->next_ms) {
			send_packet(lan, &o->to, (const uint8_t *)(o + 1), o->len);
			if (++o->sent >= max_sends) {
				drop_outgoing(lan, link);
				continue;
			}
			o->next_ms = now + resend_delays_ms[o->sent];
		}
		link = &o->next;
	}
}

void nn_lan_poll(NnLan *lan, const NnLanHandler *handler)
{
	struct sockaddr_in a;
	socklen_t a_len = sizeof(a);
	for (int i = 0; i < NN_LAN_MAX_PACKETS_PER_POLL; ++i, a_len = sizeof(a)) {
		int n = (int)recvfrom(lan->fd, (char *)lan->packet, (int)sizeof(lan->packet), 0, (struct sockaddr *)&a, &a_len);
		if (n <= 0) {
#if defined(_WIN32) || defined(__WIN32__) || defined(_WIN64)
			bool again = WSAGetLastError() == WSAEWOULDBLOCK;
#else
			bool again = errno == EAGAIN || errno == EWOULDBLOCK;
#endif
			if (n < 0 && again) {
				break;
			}
			continue;
		}
		nn_addr from = {0};
		memcpy(from.ip, &a.sin_addr, 4);
		from.port = ntohs(a.sin_port);
		if (from.port) {
			handle_packet(lan, &from, (size_t)n, handler);
		}
	}
	resend(lan);
}

bool nn_lan_send(NnLan *lan, const NnLanPeer *to, const char *signal)
{
	size_t text_len = strlen(signal);
	if (text_len > NN_LAN_MAX_SIGNAL || lan->outgoing_count >= NN_LAN_MAX_OUTGOING) {
		return false;
	}
	size_t payload_cap = NN_LAN_HEADER_SIZE + 24 + NN_LAN_MESSAGE_HEADER_SIZE + text_len;
	size_t packet_cap = NN_LAN_MAC_SIZE + payload_cap + NN_LAN_BLOCK_SIZE;
	uint8_t *payload = (uint8_t *)malloc(payload_cap);
	Outgoing *o = (Outgoing *)malloc(sizeof(Outgoing) + packet_cap);
	bool ok = payload && o;
	if (ok) {
		Writer w = { payload, 0, payload_cap, false };
		bool reliable = to->version != 0;
		if (reliable) {
			put_header(&w, lan, NN_LAN_RELIABLE, 24 + NN_LAN_MESSAGE_HEADER_SIZE + text_len);
			put_int(&w, to->id, 8);
			put_int(&w, lan->nonce, 8);
			put_int(&w, ++lan->sequence, 8);
		}
		put_message(&w, lan, to->id, signal);
		o->len = w.failed ? 0 : nn_lan_seal(payload, w.len, (uint8_t *)(o + 1), packet_cap);
		ok = send_packet(lan, &to->addr, (const uint8_t *)(o + 1), o->len);
		if (ok && reliable) {
			o->to = to->addr;
			o->peer = to->id;
			o->sequence = lan->sequence;
			o->sent = 0;
			o->next_ms = nn_now_ms() + resend_delays_ms[0];
			o->next = lan->outgoing;
			lan->outgoing = o;
			++lan->outgoing_count;
			o = NULL;
		}
	}
	free(payload);
	free(o);
	return ok;
}
