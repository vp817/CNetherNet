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

#include "nn_crypto.h"
#include "nn_http.h"
#include "nn_internal.h"
#include "nn_lan.h"
#include "nn_signal.h"
#include "nn_signaling.h"
#include <rtc/rtc.h>
#include <openssl/rand.h>
#include <openssl/x509.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(_WIN32) || defined(__WIN32__) || defined(_WIN64)
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#endif

_Static_assert(sizeof(nn_atomic_bool) == sizeof(bool) && _Alignof(nn_atomic_bool) == _Alignof(bool), "atomic_bool != bool, C++ users would see another NetherNet");
_Static_assert(sizeof(nn_atomic_size) == sizeof(size_t) && _Alignof(nn_atomic_size) == _Alignof(size_t), "atomic_size_t != size_t, C++ users would see another NetherNet");

typedef struct _EarlyMessage
{
	struct _EarlyMessage *next;

	NetherNetChannel channel;
	size_t size;
} EarlyMessage;

#define NN_EARLY_MAX_BYTES (1024 * 1024)
#define NN_MAX_IDENTITY_SIZE (32 * 1024)

typedef enum
{
	NN_ROUTE_HTTP,
	NN_ROUTE_LAN,
	NN_ROUTE_SIGNALING
} NnRoute;

typedef struct
{
	NnRoute route;
	unsigned long http_conn_id;
	uint64_t signal_id;
	NnLanPeer lan_peer;
	char player_id[64];
} ReplyTo;

typedef struct
{
	ReplyTo reply_to;
	const nn_addr *client;
	nn_str network_id;
	nn_str sdp;
	const char **ice_servers;
	int ice_server_count;
} Offer;

typedef struct NnIpCount
{
	char ip[48];
	int pending;
	int total;
	struct NnIpCount *next;
} NnIpCount;

typedef struct _NetherNetConnection
{
	NetherNet *nn;
	uint64_t id;
	char network_id[128];
	PlayerIdentity identity;
	char remote_address[64];
	char remote_ip[48];
	NnIpCount *ip_count;
	bool counted_pending;
	size_t queued_bytes;

	int pc;
	atomic_int reliable_dc;
	atomic_int unreliable_dc;
	ReplyTo reply_to;
	int remote_candidates;
	uint64_t created_ms;
	bool outgoing;

	atomic_bool gathered;
	atomic_bool reliable_open;
	atomic_bool unreliable_open;
	atomic_bool connected;
	atomic_bool closed;
	atomic_bool pinned;
	atomic_bool disconnect_sent;
	atomic_bool pc_closed;

	bool drain;
	uint64_t drain_deadline;
	uint64_t drain_sent_ms;

	int64_t message_tokens;
	uint64_t message_tokens_ms;

	nn_mutex_t reasm_mtx;
	uint8_t *reasm;
	size_t reasm_len;
	size_t reasm_cap;
	int reasm_expect;

	EarlyMessage *early_head;
	EarlyMessage *early_tail;
	size_t early_bytes;

	struct _NetherNetConnection *next;
	struct _NetherNetConnection *bucket_next;
	struct _NetherNetConnection *signal_next;
	struct _NetherNetConnection *unanswered_next;
	struct _NetherNetConnection *draining_next;
} NetherNetConnection;

static void close_connection(NetherNetConnection *conn);
static void inbound_release(NetherNet *nn, size_t n);
static bool learn_remote_address(NetherNetConnection *conn);

static bool push_event(NetherNet *nn, NetherNetEventType type, NetherNetConnection *conn, NetherNetChannel channel, uint8_t *data, size_t len)
{
	size_t cost = type == NN_EVENT_DATA ? len + sizeof(NetherNetEvent) : 0;
	NetherNetEvent *ev = (NetherNetEvent *)calloc(1, sizeof(NetherNetEvent));
	if (!ev) {
		free(data);
		if (cost) {
			close_connection(conn);
		}
		return false;
	}
	ev->type = type;
	ev->connection_id = conn->id;
	snprintf(ev->network_id, sizeof(ev->network_id), "%s", conn->network_id);
	ev->identity = conn->identity;
	ev->channel = channel;
	ev->data = data;
	ev->len = len;

	nn_mutex_lock(&nn->_events_mtx);
	if (cost && (conn->queued_bytes + cost > NN_MAX_QUEUED_BYTES_PER_CONN || nn->_events_bytes + cost > NN_MAX_QUEUED_BYTES_TOTAL)) {
		nn_mutex_unlock(&nn->_events_mtx);
		nn_trace("conn %llu: event queue limit reached, closing", (unsigned long long)conn->id);
		free(data);
		free(ev);
		close_connection(conn);
		return false;
	}
	conn->queued_bytes += cost;
	nn->_events_bytes += cost;
	snprintf(ev->remote_address, sizeof(ev->remote_address), "%s", conn->remote_address);
	if (nn->_events_tail) {
		nn->_events_tail->_next = ev;
	} else {
		nn->_events_head = ev;
	}
	nn->_events_tail = ev;
	nn_mutex_unlock(&nn->_events_mtx);
	return true;
}

static void emit_disconnected(NetherNetConnection *conn)
{
	if (!atomic_exchange(&conn->disconnect_sent, true)) {
		push_event(conn->nn, NN_EVENT_DISCONNECTED, conn, NN_CHANNEL_RELIABLE, NULL, 0);
	}
}

static uint64_t hash_text(uint64_t seed, const char *text)
{
	uint64_t h = 0xcbf29ce484222325ULL ^ seed;
	for (const unsigned char *p = (const unsigned char *)text; *p; ++p) {
		h ^= *p;
		h *= 0x100000001b3ULL;
	}
	return h;
}

static NnIpCount **find_ip_count(NetherNet *nn, const char *ip)
{
	uint64_t h = hash_text(nn->_name_seed, ip);
	NnIpCount **link = &nn->_ip_buckets[(h ^ (h >> 32)) % NN_IP_BUCKETS];
	while (*link && strcmp((*link)->ip, ip)) {
		link = &(*link)->next;
	}
	return link;
}

static void stop_pending_locked(NetherNetConnection *conn)
{
	if (conn->ip_count && conn->counted_pending) {
		conn->counted_pending = false;
		--conn->ip_count->pending;
		--conn->nn->_pending;
	}
}

static void count_connected(NetherNetConnection *conn)
{
	nn_mutex_lock(&conn->nn->_limits_mtx);
	stop_pending_locked(conn);
	nn_mutex_unlock(&conn->nn->_limits_mtx);
}

static void uncount_connection(NetherNetConnection *conn)
{
	NetherNet *nn = conn->nn;
	nn_mutex_lock(&nn->_limits_mtx);
	stop_pending_locked(conn);
	NnIpCount *count = conn->ip_count;
	conn->ip_count = NULL;
	if (count && !--count->total) {
		*find_ip_count(nn, count->ip) = count->next;
		free(count);
	}
	nn_mutex_unlock(&nn->_limits_mtx);
}

static void close_connection(NetherNetConnection *conn)
{
	if (atomic_exchange(&conn->closed, true)) {
		return;
	}
	uncount_connection(conn);
	if (atomic_load(&conn->connected)) {
		emit_disconnected(conn);
	}
}

static void free_connection(NetherNetConnection *conn)
{
	if (conn->pc >= 0) {
		rtcSetStateChangeCallback(conn->pc, NULL);
		rtcSetGatheringStateChangeCallback(conn->pc, NULL);
		rtcSetIceStateChangeCallback(conn->pc, NULL);
		rtcSetDataChannelCallback(conn->pc, NULL);
		rtcSetUserPointer(conn->pc, NULL);
	}
	int dcs[2] = { atomic_load(&conn->reliable_dc), atomic_load(&conn->unreliable_dc) };
	for (int i = 0; i < 2; ++i) {
		if (dcs[i] >= 0) {
			rtcSetOpenCallback(dcs[i], NULL);
			rtcSetClosedCallback(dcs[i], NULL);
			rtcSetMessageCallback(dcs[i], NULL);
			rtcSetUserPointer(dcs[i], NULL);
		}
	}
	for (int i = 0; i < 2; ++i) {
		if (dcs[i] >= 0) {
			rtcDeleteDataChannel(dcs[i]);
		}
	}
	if (conn->pc >= 0) {
		rtcDeletePeerConnection(conn->pc);
	}
	inbound_release(conn->nn, conn->reasm_cap);
	free(conn->reasm);
	while (conn->early_head) {
		EarlyMessage *m = conn->early_head;
		conn->early_head = m->next;
		inbound_release(conn->nn, sizeof(EarlyMessage) + m->size);
		free(m);
	}
	nn_mutex_destroy(&conn->reasm_mtx);
	uncount_connection(conn);
	free(conn);
}

static void RTC_API on_rtc_state_change(int pc, rtcState state, void *ptr)
{
	(void)pc;
	NetherNetConnection *conn = (NetherNetConnection *)ptr;
	nn_trace("conn %llu: peer state %d", (unsigned long long)conn->id, (int)state);
	if (state == RTC_DISCONNECTED || state == RTC_FAILED || state == RTC_CLOSED) {
		close_connection(conn);
	}
	if (state == RTC_CLOSED) {
		atomic_store(&conn->pc_closed, true);
	}
}

static void RTC_API on_rtc_ice_state_change(int pc, rtcIceState state, void *ptr)
{
	(void)pc;
	NetherNetConnection *conn = (NetherNetConnection *)ptr;
	static const char *names[] = { "new", "checking", "connected", "completed", "failed", "disconnected", "closed" };
	nn_trace("conn %llu: ice %s", (unsigned long long)conn->id, (unsigned)state < 7 ? names[state] : "?");
}

static void RTC_API on_rtc_gathering_change(int pc, rtcGatheringState state, void *ptr)
{
	(void)pc;
	NetherNetConnection *conn = (NetherNetConnection *)ptr;
	if (state == RTC_GATHERING_COMPLETE) {
		atomic_store(&conn->gathered, true);
	}
}

static bool inbound_reserve(NetherNet *nn, size_t n)
{
	if (atomic_fetch_add(&nn->_inbound_bytes, n) + n > NN_MAX_INBOUND_BUFFERED_TOTAL) {
		atomic_fetch_sub(&nn->_inbound_bytes, n);
		return false;
	}
	return true;
}

static void inbound_release(NetherNet *nn, size_t n)
{
	atomic_fetch_sub(&nn->_inbound_bytes, n);
}

static bool reasm_append(NetherNetConnection *conn, const uint8_t *data, size_t len)
{
	if (len > NN_MAX_REASSEMBLY_SIZE - conn->reasm_len) {
		return false;
	}
	if (conn->reasm_len + len > conn->reasm_cap) {
		size_t cap = conn->reasm_cap ? conn->reasm_cap : 4096;
		while (cap < conn->reasm_len + len) {
			cap *= 2;
		}
		if (!inbound_reserve(conn->nn, cap - conn->reasm_cap)) {
			return false;
		}
		uint8_t *p = (uint8_t *)realloc(conn->reasm, cap);
		if (!p) {
			inbound_release(conn->nn, cap - conn->reasm_cap);
			return false;
		}
		conn->reasm = p;
		conn->reasm_cap = cap;
	}
	memcpy(conn->reasm + conn->reasm_len, data, len);
	conn->reasm_len += len;
	return true;
}

static void emit_copy(NetherNetConnection *conn, NetherNetChannel channel, const uint8_t *data, size_t len)
{
	uint8_t *copy = (uint8_t *)malloc(len ? len : 1);
	if (!copy) {
		close_connection(conn);
		return;
	}
	memcpy(copy, data, len);
	push_event(conn->nn, NN_EVENT_DATA, conn, channel, copy, len);
}

static bool handle_message_locked(NetherNetConnection *conn, NetherNetChannel channel, const uint8_t *message, size_t size)
{
	uint8_t remaining = message[0];
	const uint8_t *body = message + 1;
	size_t body_len = size - 1;

	if (channel == NN_CHANNEL_UNRELIABLE) {
		if (!remaining) {
			emit_copy(conn, NN_CHANNEL_UNRELIABLE, body, body_len);
		}
		return true;
	}

	if (conn->reasm_expect < 0) {
		if (!remaining) {
			emit_copy(conn, NN_CHANNEL_RELIABLE, body, body_len);
		} else if (reasm_append(conn, body, body_len)) {
			conn->reasm_expect = remaining - 1;
		} else {
			return false;
		}
		return true;
	}
	if (remaining != conn->reasm_expect || !reasm_append(conn, body, body_len)) {
		conn->reasm_len = 0;
		conn->reasm_expect = -1;
		return false;
	}
	if (!remaining) {
		inbound_release(conn->nn, conn->reasm_cap);
		push_event(conn->nn, NN_EVENT_DATA, conn, NN_CHANNEL_RELIABLE, conn->reasm, conn->reasm_len);
		conn->reasm = NULL;
		conn->reasm_len = 0;
		conn->reasm_cap = 0;
		conn->reasm_expect = -1;
	} else {
		conn->reasm_expect = remaining - 1;
	}
	return true;
}

static void check_connected(NetherNetConnection *conn)
{
	if (!atomic_load(&conn->reliable_open) || !atomic_load(&conn->unreliable_open) || atomic_load(&conn->closed)) {
		return;
	}
	if (conn->reply_to.route == NN_ROUTE_SIGNALING && !learn_remote_address(conn)) {
		close_connection(conn);
		return;
	}
	nn_mutex_lock(&conn->reasm_mtx);
	if (!atomic_load(&conn->connected) && !atomic_load(&conn->closed)) {
		push_event(conn->nn, NN_EVENT_CONNECTED, conn, NN_CHANNEL_RELIABLE, NULL, 0);
		atomic_store(&conn->connected, true);
		count_connected(conn);
		if (atomic_load(&conn->closed)) {
			emit_disconnected(conn);
		}

		while (conn->early_head) {
			EarlyMessage *m = conn->early_head;
			conn->early_head = m->next;
			bool ok = !atomic_load(&conn->closed) && handle_message_locked(conn, m->channel, (const uint8_t *)(m + 1), m->size);
			inbound_release(conn->nn, sizeof(EarlyMessage) + m->size);
			free(m);
			if (!ok) {
				close_connection(conn);
			}
		}
		conn->early_tail = NULL;
		conn->early_bytes = 0;
	}
	nn_mutex_unlock(&conn->reasm_mtx);
}

static void RTC_API on_dc_open(int dc, void *ptr)
{
	NetherNetConnection *conn = (NetherNetConnection *)ptr;
	if (dc == atomic_load(&conn->reliable_dc)) {
		atomic_store(&conn->reliable_open, true);
	} else if (dc == atomic_load(&conn->unreliable_dc)) {
		atomic_store(&conn->unreliable_open, true);
	}
	check_connected(conn);
}

static void RTC_API on_dc_closed(int dc, void *ptr)
{
	(void)dc;
	close_connection((NetherNetConnection *)ptr);
}

static bool message_rate_ok_locked(NetherNetConnection *conn)
{
	int64_t rate = conn->nn->max_messages_per_sec ? conn->nn->max_messages_per_sec : NN_DEFAULT_MAX_MESSAGES_PER_SEC;
	if (rate < 0 || conn->outgoing) {
		return true;
	}
	uint64_t now = nn_now_ms();
	int64_t burst = rate * 4000;
	uint64_t elapsed = now - conn->message_tokens_ms;
	conn->message_tokens = !conn->message_tokens_ms || elapsed >= 4000 ? burst : conn->message_tokens + (int64_t)elapsed * rate;
	if (conn->message_tokens > burst) {
		conn->message_tokens = burst;
	}
	conn->message_tokens_ms = now;
	if (conn->message_tokens < 1000) {
		return false;
	}
	conn->message_tokens -= 1000;
	return true;
}

static void RTC_API on_dc_message(int dc, const char *message, int size, void *ptr)
{
	NetherNetConnection *conn = (NetherNetConnection *)ptr;
	NetherNetChannel channel = dc == atomic_load(&conn->unreliable_dc) ? NN_CHANNEL_UNRELIABLE : NN_CHANNEL_RELIABLE;
	nn_trace("conn %llu: recv %s size %d remaining %d connected %d", (unsigned long long)conn->id, channel == NN_CHANNEL_UNRELIABLE ? "unreliable" : "reliable", size, size > 0 ? (uint8_t)message[0] : -1, (int)atomic_load(&conn->connected));
	if (size < 1) {
		close_connection(conn);
		return;
	}
	if (atomic_load(&conn->closed)) {
		return;
	}

	nn_mutex_lock(&conn->reasm_mtx);
	bool ok = message_rate_ok_locked(conn);
	if (!ok) {
		nn_trace("conn %llu: too many messages per second, closing", (unsigned long long)conn->id);
	} else if (!atomic_load(&conn->connected)) {
		if (conn->early_bytes + (size_t)size > NN_EARLY_MAX_BYTES) {
			ok = false;
		} else {
			size_t cost = sizeof(EarlyMessage) + (size_t)size;
			EarlyMessage *m = NULL;
			if (inbound_reserve(conn->nn, cost)) {
				m = (EarlyMessage *)malloc(cost);
				if (!m) {
					inbound_release(conn->nn, cost);
				}
			}
			if (!m) {
				ok = false;
			} else {
				m->next = NULL;
				m->channel = channel;
				m->size = (size_t)size;
				memcpy(m + 1, message, (size_t)size);
				if (conn->early_tail) {
					conn->early_tail->next = m;
				} else {
					conn->early_head = m;
				}
				conn->early_tail = m;
				conn->early_bytes += (size_t)size;
				nn_trace("conn %llu: queued until both channels are open", (unsigned long long)conn->id);
			}
		}
	} else {
		ok = handle_message_locked(conn, channel, (const uint8_t *)message, (size_t)size);
	}
	nn_mutex_unlock(&conn->reasm_mtx);
	if (!ok) {
		close_connection(conn);
	}
}

static void RTC_API on_rtc_data_channel(int pc, int dc, void *ptr)
{
	(void)pc;
	NetherNetConnection *conn = (NetherNetConnection *)ptr;
	char label[64];
	if (rtcGetDataChannelLabel(dc, label, sizeof(label)) < 0) {
		rtcDeleteDataChannel(dc);
		close_connection(conn);
		return;
	}

	int expected = -1;
	if ((strcmp(label, NN_RELIABLE_CHANNEL_LABEL) || !atomic_compare_exchange_strong(&conn->reliable_dc, &expected, dc)) && (strcmp(label, NN_UNRELIABLE_CHANNEL_LABEL) || !atomic_compare_exchange_strong(&conn->unreliable_dc, &expected, dc))) {
		nn_trace("unexpected data channel: %s", label);
		rtcDeleteDataChannel(dc);
		close_connection(conn);
		return;
	}

	rtcSetUserPointer(dc, conn);
	rtcSetOpenCallback(dc, on_dc_open);
	rtcSetClosedCallback(dc, on_dc_closed);
	rtcSetMessageCallback(dc, on_dc_message);
	if (rtcIsOpen(dc)) {
		on_dc_open(dc, conn);
	}
}

static X509_STORE *load_ca_store(void)
{
	X509_STORE *store = X509_STORE_new();
	if (!store) {
		return NULL;
	}
	bool loaded = false;
	const char *file = getenv("SSL_CERT_FILE");
	const char *dir = getenv("SSL_CERT_DIR");
	if (file && *file && X509_STORE_load_file(store, file) == 1) {
		loaded = true;
	}
	if (dir && *dir && X509_STORE_load_path(store, dir) == 1) {
		loaded = true;
	}
	if (!loaded) {
#if defined(_WIN32) || defined(__WIN32__) || defined(_WIN64)
#if OPENSSL_VERSION_NUMBER >= 0x30200000L
		loaded = X509_STORE_load_store(store, "org.openssl.winstore://") == 1;
#endif
#else
		static const char *bundles[] = {
			"/etc/ssl/certs/ca-certificates.crt",
			"/etc/pki/tls/certs/ca-bundle.crt",
			"/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
			"/etc/ssl/ca-bundle.pem",
			"/etc/ssl/cert.pem",
			"/opt/homebrew/etc/openssl@3/cert.pem",
			"/usr/local/etc/openssl@3/cert.pem",
			"/usr/local/etc/openssl/cert.pem"
		};
		for (size_t i = 0; i < sizeof(bundles) / sizeof(bundles[0]) && !loaded; ++i) {
			loaded = X509_STORE_load_file(store, bundles[i]) == 1;
		}
#endif
	}
	if (!loaded) {
		X509_STORE_free(store);
		return NULL;
	}
	return store;
}

static bool ensure_ca_store(NetherNet *nn)
{
	nn_mutex_lock(&nn->_http_mtx);
	if (!nn->_ca_store) {
		nn->_ca_store = load_ca_store();
	}
	bool ok = nn->_ca_store != NULL;
	nn_mutex_unlock(&nn->_http_mtx);
	return ok;
}

static char *http_request(NetherNet *nn, const char *method, const char *url, const char *content_type, const char *body, size_t body_len, int *status, size_t *body_len_out, int timeout_ms)
{
	if (!strncmp(url, "https://", 8) && !ensure_ca_store(nn)) {
		nn_trace("no CA certificates found, unable to use https");
		return NULL;
	}
	NnHttpCall call = {0};
	call.method = method;
	call.url = url;
	call.content_type = content_type;
	call.body = body;
	call.body_len = body_len;
	call.max_response = NN_HTTP_MAX_RESPONSE_SIZE;
	call.ca_store = (X509_STORE *)nn->_ca_store;
	call.timeout_ms = timeout_ms;
	call.cancel = &nn->_stopping;
	return nn_http_call(&call, status, body_len_out);
}

char *nn_http_get(NetherNet *nn, const char *url)
{
	int status = 0;
	char *body = http_request(nn, "GET", url, NULL, NULL, 0, &status, NULL, 10000);
	if (body && status != NN_STATUS_OK) {
		free(body);
		body = NULL;
	}
	return body;
}

static bool next_attribute(nn_str sdp, const char *attr, size_t *cursor, nn_str *value)
{
	const size_t attr_len = strlen(attr);
	size_t pos = *cursor;
	while (pos < sdp.len) {
		size_t line_start = pos;
		while (pos < sdp.len && sdp.buf[pos] != '\n') {
			++pos;
		}
		size_t line_len = pos - line_start;
		if (pos < sdp.len) {
			++pos;
		}
		if (line_len > 0 && sdp.buf[line_start + line_len - 1] == '\r') {
			--line_len;
		}
		if (line_len >= attr_len && !memcmp(sdp.buf + line_start, attr, attr_len)) {
			*value = nn_str_n(sdp.buf + line_start + attr_len, line_len - attr_len);
			*cursor = pos;
			return true;
		}

	}
	*cursor = pos;
	return false;
}

static bool valid_fingerprint_field(nn_str s, size_t max, bool is_digest)
{
	if (!s.len || s.len > max) {
		return false;
	}
	for (size_t i = 0; i < s.len; ++i) {
		char x = s.buf[i];
		bool ok = is_digest ? ((x >= '0' && x <= '9') || (x >= 'A' && x <= 'F') || (x >= 'a' && x <= 'f') || x == ':')
				: ((x >= '0' && x <= '9') || (x >= 'a' && x <= 'z') || (x >= 'A' && x <= 'Z') || x == '-');
		if (!ok) {
			return false;
		}
	}
	return true;
}

static NnIdentityError build_fingerprints_json(nn_str sdp, char *out, size_t out_size, size_t *out_len)
{
	size_t cursor = 0;
	nn_str fp;
	int count = 0;
	size_t n = snprintf(out, out_size, "{\"fingerprint\":[");
	while (next_attribute(sdp, "a=fingerprint:", &cursor, &fp)) {
		while (fp.len > 0 && fp.buf[0] == ' ') ++fp.buf, --fp.len;
		const char *sp = memchr(fp.buf, ' ', fp.len);
		if (sp == NULL) {
			continue;
		}
		nn_str algo = nn_str_n(fp.buf, (size_t)(sp - fp.buf));
		nn_str digest = nn_str_n(sp + 1, fp.len - algo.len - 1);

		if (!valid_fingerprint_field(algo, MAX_FINGERPRINT_ALGO_LEN, false) || !valid_fingerprint_field(digest, MAX_FINGERPRINT_DIGEST_LEN, true)) {
			return NN_IDENTITY_BAD_FINGERPRINT;
		}
		if (count >= MAX_FINGERPRINTS_COUNT) {
			return NN_IDENTITY_TOO_MANY_FINGERPRINTS;
		}

		n += snprintf(out + n, out_size - n, "%s{\"algorithm\":\"%.*s\",\"digest\":\"%.*s\"}", (count > 0 ? "," : ""), (int)algo.len, algo.buf, (int)digest.len, digest.buf);

		++count;
		if (n >= out_size) {
			return NN_IDENTITY_FINGERPRINTS_TOO_LONG;
		}
	}

	if (!count) {
		return NN_IDENTITY_NO_FINGERPRINT;
	}

	n += snprintf(out + n, out_size - n, "]}");
	if (n >= out_size) {
		return NN_IDENTITY_FINGERPRINTS_TOO_LONG;
	}
	*out_len = n;
	return NN_IDENTITY_OK;
}

static bool numeric_candidate(const char *line, size_t len)
{
	size_t pos = 0, field = 0;
	while (pos < len && field < 4) {
		while (pos < len && line[pos] != ' ') {
			++pos;
		}
		while (pos < len && line[pos] == ' ') {
			++pos;
		}
		++field;
	}
	size_t start = pos;
	while (pos < len && line[pos] != ' ' && line[pos] != '\r' && line[pos] != '\n') {
		++pos;
	}
	size_t alen = pos - start;
	if (field < 4 || !alen || alen >= INET6_ADDRSTRLEN) {
		return false;
	}
	char address[INET6_ADDRSTRLEN] = {0};
	memcpy(address, line + start, alen);
	struct in_addr v4;
	struct in6_addr v6;
	return inet_pton(AF_INET, address, &v4) == 1 || inet_pton(AF_INET6, address, &v6) == 1;
}

static char *strip_identity(nn_str sdp)
{
	char *out = (char *)malloc(sdp.len + 1);
	if (!out) {
		return NULL;
	}
	size_t pos = 0, n = 0, candidates = 0;
	while (pos < sdp.len) {
		size_t line_start = pos;
		while (pos < sdp.len && sdp.buf[pos] != '\n') {
			++pos;
		}
		if (pos < sdp.len) {
			++pos;
		}
		if (pos - line_start >= 11 && !memcmp(sdp.buf + line_start, "a=identity:", 11)) {
			continue;
		}
		if (pos - line_start >= 12 && !memcmp(sdp.buf + line_start, "a=candidate:", 12)) {
			size_t line_len = pos - line_start;
			while (line_len && (sdp.buf[line_start + line_len - 1] == '\n' || sdp.buf[line_start + line_len - 1] == '\r')) {
				--line_len;
			}
			if (candidates >= NN_MAX_REMOTE_CANDIDATES || !numeric_candidate(sdp.buf + line_start + 12, pos - line_start - 12)) {
				nn_trace("remote candidate dropped (%s): %.*s", candidates >= NN_MAX_REMOTE_CANDIDATES ? "over the cap" : "not a numeric address", (int)line_len, sdp.buf + line_start);
				continue;
			}
			nn_trace("remote candidate kept: %.*s", (int)line_len, sdp.buf + line_start);
			++candidates;
		}
		memcpy(out + n, sdp.buf + line_start, pos - line_start);
		n += pos - line_start;
	}
	out[n] = '\0';
	return out;
}

static bool valid_network_id(nn_str id)
{
	if (!id.len || id.len >= 128) {
		return false;
	}
	for (size_t i = 0; i < id.len; ++i) {
		char x = id.buf[i];
		if (!((x >= '0' && x <= '9') || (x >= 'a' && x <= 'z') || (x >= 'A' && x <= 'Z') || x == '-' || x == '_' || x == '.' || x == '~')) {
			return false;
		}
	}
	return true;
}

static uint64_t ip_group(const nn_addr *addr)
{
	const uint8_t *ip = addr->ip;
	if (!addr->is_ip6) {
		return (1ULL << 63) | ((uint64_t)ip[0] << 24) | ((uint64_t)ip[1] << 16) | ((uint64_t)ip[2] << 8) | ip[3];
	}
	uint64_t prefix = 0;
	for (int i = 0; i < 8; ++i) {
		prefix = (prefix << 8) | ip[i];
	}
	return prefix & ~(1ULL << 63);
}

static bool same_ip(const nn_addr *a, const nn_addr *b)
{
	return ip_group(a) == ip_group(b);
}

static void ip_limit_key(const nn_addr *addr, char *out, size_t out_size)
{
	uint64_t g = ip_group(addr);
	if (g >> 63) {
		snprintf(out, out_size, "%u.%u.%u.%u", (unsigned)(g >> 24) & 255, (unsigned)(g >> 16) & 255, (unsigned)(g >> 8) & 255, (unsigned)g & 255);
	} else {
		const uint8_t *ip = addr->ip;
		snprintf(out, out_size, "%02x%02x:%02x%02x:%02x%02x:%02x%02x::/64", ip[0], ip[1], ip[2], ip[3], ip[4], ip[5], ip[6], ip[7]);
	}
}

static bool take_token(struct NetherNetAcceptBucket *buckets, size_t count, const nn_addr *addr, double burst, double per_sec)
{
	uint64_t key = ip_group(addr);
	uint64_t h = key * 0x9e3779b97f4a7c15ULL;
	struct NetherNetAcceptBucket *b = &buckets[(h >> 32) % count];
	uint64_t now = nn_now_ms();
	if (b->key != key || !b->last_ms) {
		b->key = key;
		b->tokens = burst;
	} else {
		b->tokens += (double)(now - b->last_ms) * per_sec / 1000.0;
		if (b->tokens > burst) {
			b->tokens = burst;
		}
	}
	b->last_ms = now ? now : 1;
	if (b->tokens < 1.0) {
		return false;
	}
	b->tokens -= 1.0;
	return true;
}

static bool is_trusted_proxy(const NetherNet *nn, const nn_addr *addr);

static bool admit_http_connection(const NetherNet *nn, const NnHttpServer *http, const nn_addr *peer, bool proxied)
{
	size_t total = 0, from_ip = 0, from_proxies = 0;
	for (const NnHttpConn *x = http->conns; x; x = x->_next) {
		++total;
		if (x->lingering) {
			continue;
		}
		if (same_ip(&x->peer, peer)) {
			++from_ip;
		}
		if (proxied && is_trusted_proxy(nn, &x->peer)) {
			++from_proxies;
		}
	}
	return total < NN_HTTP_MAX_CONNECTIONS && (proxied ? from_proxies < NN_HTTP_MAX_CONNECTIONS_PER_PROXY : from_ip < NN_HTTP_MAX_CONNECTIONS_PER_IP);
}

static bool next_list_item(const char **s, nn_str *item)
{
	const char *p = *s;
	while (*p == ',' || *p == ' ' || *p == '\t') {
		++p;
	}
	if (!*p) {
		*s = p;
		return false;
	}
	const char *start = p;
	while (*p && *p != ',') {
		++p;
	}
	const char *end = p;
	while (end > start && (end[-1] == ' ' || end[-1] == '\t')) {
		--end;
	}
	*item = nn_str_n(start, (size_t)(end - start));
	*s = p;
	return true;
}

static bool is_trusted_proxy(const NetherNet *nn, const nn_addr *addr)
{
	const nn_addr *proxies = (const nn_addr *)nn->_proxies;
	for (size_t i = 0; i < nn->_proxy_count; ++i) {
		if (proxies[i].is_ip6 == addr->is_ip6 && !memcmp(proxies[i].ip, addr->ip, sizeof(addr->ip))) {
			return true;
		}
	}
	return false;
}

static const char *real_ip_header_name(const NetherNet *nn)
{
	return nn->real_ip_header && *nn->real_ip_header ? nn->real_ip_header : "X-Forwarded-For";
}

static bool client_address(const NetherNet *nn, const NnHttpConn *c, const NnHttpRequest *request, nn_addr *out)
{
	*out = c->peer;
	if (!is_trusted_proxy(nn, &c->peer)) {
		return true;
	}
	const char *name = real_ip_header_name(nn);
	const nn_str *header = NULL;
	for (size_t i = 0; i < request->header_count; ++i) {
		if (nn_str_ieq(request->headers[i].name, name)) {
			header = &request->headers[i].value;
		}
	}
	if (!header) {
		return false;
	}
	size_t start = 0;
	for (size_t i = 0; i < header->len; ++i) {
		if (header->buf[i] == ',') {
			start = i + 1;
		}
	}
	nn_str v = nn_str_n(header->buf + start, header->len - start);
	while (v.len && (v.buf[0] == ' ' || v.buf[0] == '\t')) {
		++v.buf, --v.len;
	}
	while (v.len && (v.buf[v.len - 1] == ' ' || v.buf[v.len - 1] == '\t')) {
		--v.len;
	}
	char text[INET6_ADDRSTRLEN + 2] = {0};
	if (!v.len || v.len >= sizeof(text)) {
		return false;
	}
	memcpy(text, v.buf, v.len);
	return nn_addr_parse(text, out);
}

static char *add_advertised_candidates(const NetherNet *nn, const char *sdp)
{
	if (!nn->_advertise_count) {
		return NULL;
	}
	typedef struct
	{
		char component[8],
			transport[8],
			priority[16],
			port[8];
		bool v6;
	} HostCandidate;
	HostCandidate found[32];
	char addresses[32][INET6_ADDRSTRLEN];
	size_t found_count = 0, address_count = 0, insert_at = 0;

	size_t pos = 0, len = strlen(sdp);
	while (pos < len) {
		size_t line_start = pos;
		while (pos < len && sdp[pos] != '\n') {
			++pos;
		}
		size_t line_end = pos;
		if (pos < len) {
			++pos;
		}
		if (line_end > line_start && sdp[line_end - 1] == '\r') {
			--line_end;
		}
		if (line_end - line_start < 12 || memcmp(sdp + line_start, "a=candidate:", 12)) {
			continue;
		}
		insert_at = pos;
		nn_str fields[8];
		size_t n = 0, p = line_start + 12;
		while (n < 8 && p < line_end) {
			size_t f = p;
			while (p < line_end && sdp[p] != ' ') {
				++p;
			}
			fields[n++] = nn_str_n(sdp + f, p - f);
			while (p < line_end && sdp[p] == ' ') {
				++p;
			}
		}
		if (n < 8 || !nn_str_eq(fields[6], "typ") || !nn_str_eq(fields[7], "host")
			|| fields[1].len >= sizeof(found[0].component) || fields[2].len >= sizeof(found[0].transport)
			|| fields[3].len >= sizeof(found[0].priority) || fields[5].len >= sizeof(found[0].port)
			|| fields[4].len >= sizeof(addresses[0])
		) {
			continue;
		}
		if (address_count < sizeof(addresses) / sizeof(addresses[0])) {
			snprintf(addresses[address_count++], sizeof(addresses[0]), "%.*s", (int)fields[4].len, fields[4].buf);
		}
		HostCandidate hc;
		snprintf(hc.component, sizeof(hc.component), "%.*s", (int)fields[1].len, fields[1].buf);
		snprintf(hc.transport, sizeof(hc.transport), "%.*s", (int)fields[2].len, fields[2].buf);
		snprintf(hc.priority, sizeof(hc.priority), "%.*s", (int)fields[3].len, fields[3].buf);
		snprintf(hc.port, sizeof(hc.port), "%.*s", (int)fields[5].len, fields[5].buf);
		hc.v6 = memchr(fields[4].buf, ':', fields[4].len) != NULL;
		bool duplicate = false;
		for (size_t i = 0; i < found_count && !duplicate; ++i) {
			duplicate = !strcmp(found[i].component, hc.component) && !strcmp(found[i].transport, hc.transport)
					&& !strcmp(found[i].port, hc.port) && found[i].v6 == hc.v6;
		}
		if (!duplicate && found_count < sizeof(found) / sizeof(found[0])) {
			found[found_count++] = hc;
		}
	}
	if (!found_count) {
		return NULL;
	}

	size_t cap = len + 2 + found_count * nn->_advertise_count * 160 + 1;
	char *out = (char *)malloc(cap);
	if (!out) {
		return NULL;
	}
	memcpy(out, sdp, insert_at);
	size_t n = insert_at;
	if (n && out[n - 1] != '\n') {
		out[n++] = '\r';
		out[n++] = '\n';
	}
	for (size_t a = 0; a < nn->_advertise_count; ++a) {
		const char *adv = nn->_advertise[a];
		bool adv_v6 = strchr(adv, ':') != NULL, local = false;
		for (size_t i = 0; i < address_count && !local; ++i) {
			local = !strcmp(addresses[i], adv);
		}
		for (size_t i = 0; i < found_count && !local; ++i) {
			if (found[i].v6 != adv_v6) {
				continue;
			}
			int w = snprintf(out + n, cap - n, "a=candidate:nnadv%zu %s %s %s %s %s typ host\r\n", a, found[i].component, found[i].transport, found[i].priority, adv, found[i].port);
			if (w < 0 || (size_t)w >= cap - n - (len - insert_at)) {
				free(out);
				return NULL;
			}
			n += (size_t)w;
		}
	}
	memcpy(out + n, sdp + insert_at, len - insert_at);
	n += len - insert_at;
	out[n] = '\0';
	return out;
}

static bool load_network_options(NetherNet *nn)
{
	free(nn->_advertise);
	nn->_advertise = NULL;
	nn->_advertise_count = 0;
	free(nn->_proxies);
	nn->_proxies = NULL;
	nn->_proxy_count = 0;
	if (nn->mtu && (nn->mtu < 576 || nn->mtu > 9000)) {
		return false;
	}
	if (nn->real_ip_header && *nn->real_ip_header) {
		size_t hl = strlen(nn->real_ip_header);
		if (hl > 64) {
			return false;
		}
		for (size_t i = 0; i < hl; ++i) {
			char x = nn->real_ip_header[i];
			if (!((x >= 'a' && x <= 'z') || (x >= 'A' && x <= 'Z') || (x >= '0' && x <= '9') || x == '-' || x == '_')) {
				return false;
			}
		}
	}
	nn_str item;
	const char *s = nn->advertise_addresses ? nn->advertise_addresses : "";
	while (next_list_item(&s, &item)) {
		char ip[48] = {0};
		struct in_addr v4;
		struct in6_addr v6;
		if (nn->_advertise_count >= NN_MAX_ADVERTISE_ADDRESSES || item.len >= sizeof(ip)) {
			return false;
		}
		memcpy(ip, item.buf, item.len);
		char canonical[48];
		if (inet_pton(AF_INET, ip, &v4) == 1) {
			inet_ntop(AF_INET, &v4, canonical, sizeof(canonical));
		} else if (inet_pton(AF_INET6, ip, &v6) == 1) {
			inet_ntop(AF_INET6, &v6, canonical, sizeof(canonical));
		} else {
			return false;
		}
		if (!nn->_advertise && !(nn->_advertise = (char (*)[48])calloc(NN_MAX_ADVERTISE_ADDRESSES, sizeof(*nn->_advertise)))) {
			return false;
		}
		memcpy(nn->_advertise[nn->_advertise_count++], canonical, sizeof(canonical));
	}
	s = nn->trusted_proxies ? nn->trusted_proxies : "";
	while (next_list_item(&s, &item)) {
		char ip[48] = {0};
		if (nn->_proxy_count >= NN_MAX_TRUSTED_PROXIES || item.len >= sizeof(ip)) {
			return false;
		}
		memcpy(ip, item.buf, item.len);
		nn_addr a;
		if (!nn_addr_parse(ip, &a)) {
			return false;
		}
		if (!nn->_proxies && !(nn->_proxies = calloc(NN_MAX_TRUSTED_PROXIES, sizeof(nn_addr)))) {
			return false;
		}
		((nn_addr *)nn->_proxies)[nn->_proxy_count++] = a;
	}
	return true;
}

static int limit_or(int value, int fallback)
{
	return value > 0 ? value : fallback;
}

static NetherNetConnection **conn_bucket(NetherNet *nn, uint64_t connection_id)
{
	return &nn->_conn_buckets[connection_id % NN_CONN_BUCKETS];
}

static NetherNetConnection *find_connection(NetherNet *nn, uint64_t connection_id)
{
	NetherNetConnection *conn = *conn_bucket(nn, connection_id);
	while (conn && conn->id != connection_id) {
		conn = conn->bucket_next;
	}
	return conn;
}

static NetherNetConnection **signal_bucket(NetherNet *nn, uint64_t signal_id)
{
	return &nn->_signal_buckets[signal_id % NN_SIGNAL_BUCKETS];
}

static bool same_sender(const ReplyTo *a, const ReplyTo *b)
{
	return a->signal_id == b->signal_id && a->route == b->route && a->lan_peer.id == b->lan_peer.id && same_ip(&a->lan_peer.addr, &b->lan_peer.addr) && !strcmp(a->player_id, b->player_id);
}

static NetherNetConnection *find_by_signal(NetherNet *nn, const ReplyTo *sender)
{
	NetherNetConnection *conn = *signal_bucket(nn, sender->signal_id);
	while (conn && !same_sender(&conn->reply_to, sender)) {
		conn = conn->signal_next;
	}
	return conn;
}

static void link_connection(NetherNet *nn, NetherNetConnection *conn)
{
	NetherNetConnection **bucket = conn_bucket(nn, conn->id);
	conn->bucket_next = *bucket;
	*bucket = conn;
	conn->next = nn->_conns;
	nn->_conns = conn;
	if (conn->reply_to.route != NN_ROUTE_HTTP) {
		bucket = signal_bucket(nn, conn->reply_to.signal_id);
		conn->signal_next = *bucket;
		*bucket = conn;
	}
	if (!conn->outgoing) {
		conn->unanswered_next = nn->_unanswered;
		nn->_unanswered = conn;
	}
}

static void unlink_lookups(NetherNet *nn, NetherNetConnection *conn)
{
	NetherNetConnection **link = conn_bucket(nn, conn->id);
	while (*link && *link != conn) {
		link = &(*link)->bucket_next;
	}
	if (*link) {
		*link = conn->bucket_next;
	}
	link = signal_bucket(nn, conn->reply_to.signal_id);
	while (*link && *link != conn) {
		link = &(*link)->signal_next;
	}
	if (*link) {
		*link = conn->signal_next;
	}
	link = &nn->_unanswered;
	while (*link && *link != conn) {
		link = &(*link)->unanswered_next;
	}
	if (*link) {
		*link = conn->unanswered_next;
	}
	link = &nn->_draining;
	while (*link && *link != conn) {
		link = &(*link)->draining_next;
	}
	if (*link) {
		*link = conn->draining_next;
	}
}

static bool within_limits_locked(const NetherNet *nn, const NnIpCount *count)
{
	return nn->_pending < limit_or(nn->max_pending, NN_DEFAULT_MAX_PENDING)
		&& (!count || (count->pending < limit_or(nn->max_pending_per_ip, NN_DEFAULT_MAX_PENDING_PER_IP)
			&& count->total < limit_or(nn->max_connections_per_ip, NN_DEFAULT_MAX_CONNECTIONS_PER_IP)));
}

static bool admit_offer(NetherNet *nn, const char *ip)
{
	nn_mutex_lock(&nn->_limits_mtx);
	bool admitted = within_limits_locked(nn, *find_ip_count(nn, ip));
	nn_mutex_unlock(&nn->_limits_mtx);
	return admitted;
}

typedef struct
{
	uint64_t key;
	char name[64];
} AclName;

typedef struct
{
	uint64_t key;
} AclIp;

static bool acl_lower_name(const char *in, char out[64])
{
	size_t n = strlen(in);
	if (!n || n >= 64) {
		return false;
	}
	for (size_t i = 0; i <= n; ++i) {
		char x = in[i];
		out[i] = x >= 'A' && x <= 'Z' ? (char)(x + 32) : x;
	}
	return true;
}

static bool acl_has_name_locked(NetherNet *nn, const IVec *list, const char *name)
{
	AclName k;
	if (!acl_lower_name(name, k.name)) {
		return false;
	}
	k.key = hash_text(nn->_name_seed, k.name);
	const AclName *e = (const AclName *)nn_ivec_find(list, &k);
	return e && !strcmp(e->name, k.name);
}

bool nn_acl_set(NetherNet *nn, NetherNetAclList list, const char *const *entries, size_t count)
{
	if (!nn || !nn->_initialized || (count && !entries)) {
		return false;
	}
	bool ips = list == NN_ACL_BANNED_IPS;
	IVec fresh;
	if (nn_ivec_new(&fresh, ips ? sizeof(AclIp) : sizeof(AclName))) {
		return false;
	}
	for (size_t i = 0; i < count; ++i) {
		if (!entries[i]) {
			continue;
		}
		int rc = 0;
		if (ips) {
			nn_addr addr;
			if (!nn_addr_parse(entries[i], &addr)) {
				continue;
			}
			AclIp e = { ip_group(&addr) };
			rc = nn_ivec_put(&fresh, &e);
		} else {
			AclName e;
			if (!acl_lower_name(entries[i], e.name)) {
				continue;
			}
			e.key = hash_text(nn->_name_seed, e.name);
			rc = nn_ivec_put(&fresh, &e);
		}
		if (rc) {
			nn_ivec_destroy(&fresh);
			return false;
		}
	}
	IVec *target = ips ? &nn->_banned_ips : list == NN_ACL_WHITELIST ? &nn->_whitelist : &nn->_banned_names;
	nn_mutex_lock(&nn->_acl_mtx);
	IVec old = *target;
	*target = fresh;
	nn_mutex_unlock(&nn->_acl_mtx);
	nn_ivec_destroy(&old);
	return true;
}

void nn_acl_set_whitelist_enabled(NetherNet *nn, bool enabled)
{
	if (!nn || !nn->_initialized) {
		return;
	}
	nn_mutex_lock(&nn->_acl_mtx);
	nn->_whitelist_enabled = enabled;
	nn_mutex_unlock(&nn->_acl_mtx);
}

void nn_acl_set_policy(NetherNet *nn, bool reject_banned, bool reject_not_whitelisted, bool reject_when_full)
{
	if (!nn || !nn->_initialized) {
		return;
	}
	nn_mutex_lock(&nn->_acl_mtx);
	nn->_reject_banned = reject_banned;
	nn->_reject_not_whitelisted = reject_not_whitelisted;
	nn->_reject_when_full = reject_when_full;
	nn_mutex_unlock(&nn->_acl_mtx);
}

void nn_acl_set_capacity(NetherNet *nn, int players, int max_players)
{
	if (!nn || !nn->_initialized) {
		return;
	}
	nn_mutex_lock(&nn->_acl_mtx);
	nn->_players = players;
	nn->_max_players = max_players;
	nn_mutex_unlock(&nn->_acl_mtx);
}

typedef enum
{
	NN_REFUSE_NONE,
	NN_REFUSE_BANNED,
	NN_REFUSE_NOT_WHITELISTED,
	NN_REFUSE_SERVER_FULL,
	NN_REFUSE_TOO_MANY_CONNECTIONS,
	NN_REFUSE_BAD_NETWORK_ID,
	NN_REFUSE_NO_IDENTITY,
	NN_REFUSE_BAD_IDENTITY,
	NN_REFUSE_INCOMPLETE_IDENTITY,
	NN_REFUSE_BAD_JWT,
	NN_REFUSE_BAD_TOKEN,
	NN_REFUSE_BAD_JWS,
	NN_REFUSE_BAD_FINGERPRINT,
	NN_REFUSE_BAD_FINGERPRINT_SIGNATURE,
	NN_REFUSE_BAD_OFFER,
	NN_REFUSE_OUT_OF_MEMORY,
	NN_REFUSE_NO_PEER_CONNECTION,
	NN_REFUSE_NO_ANSWER,
	NN_REFUSE_NOT_FOUND
} NnRefusal;

static const struct
{
	NnHttpStatus status;
	NnConnectError connect_error;
	const char *text;
} nn_refusals[] = {
	[NN_REFUSE_NONE] = { NN_STATUS_OK, NN_CONNECT_ERROR_NONE, "" },
	[NN_REFUSE_BANNED] = { NN_STATUS_FORBIDDEN, NN_CONNECT_ERROR_IDENTITY_NOT_ALLOWED, "Banned.\n" },
	[NN_REFUSE_NOT_WHITELISTED] = { NN_STATUS_FORBIDDEN, NN_CONNECT_ERROR_IDENTITY_NOT_ALLOWED, "Not whitelisted.\n" },
	[NN_REFUSE_SERVER_FULL] = { NN_STATUS_UNAVAILABLE, NN_CONNECT_ERROR_IGNORED, "Server is full.\n" },
	[NN_REFUSE_TOO_MANY_CONNECTIONS] = { NN_STATUS_TOO_MANY_REQUESTS, NN_CONNECT_ERROR_IGNORED, "Too many connections.\n" },
	[NN_REFUSE_BAD_NETWORK_ID] = { NN_STATUS_BAD_REQUEST, NN_CONNECT_ERROR_REMOTE_DESCRIPTION, "Invalid network id.\n" },
	[NN_REFUSE_NO_IDENTITY] = { NN_STATUS_BAD_REQUEST, NN_CONNECT_ERROR_IDENTITY_NOT_ALLOWED, "Unable to parse identity.\n" },
	[NN_REFUSE_BAD_IDENTITY] = { NN_STATUS_BAD_REQUEST, NN_CONNECT_ERROR_IDENTITY_NOT_ALLOWED, "Unable to decode identity.\n" },
	[NN_REFUSE_INCOMPLETE_IDENTITY] = { NN_STATUS_BAD_REQUEST, NN_CONNECT_ERROR_IDENTITY_NOT_ALLOWED, "Incomplete identity.\n" },
	[NN_REFUSE_BAD_JWT] = { NN_STATUS_BAD_REQUEST, NN_CONNECT_ERROR_IDENTITY_NOT_ALLOWED, "Invalid JWT.\n" },
	[NN_REFUSE_BAD_TOKEN] = { NN_STATUS_UNAUTHORIZED, NN_CONNECT_ERROR_IDENTITY_NOT_ALLOWED, "Unable to validate GameServerToken.\n" },
	[NN_REFUSE_BAD_JWS] = { NN_STATUS_BAD_REQUEST, NN_CONNECT_ERROR_IDENTITY_NOT_ALLOWED, "Invalid JWS.\n" },
	[NN_REFUSE_BAD_FINGERPRINT] = { NN_STATUS_BAD_REQUEST, NN_CONNECT_ERROR_IDENTITY_NOT_ALLOWED, "Invalid fingerprint.\n" },
	[NN_REFUSE_BAD_FINGERPRINT_SIGNATURE] = { NN_STATUS_FORBIDDEN, NN_CONNECT_ERROR_IDENTITY_NOT_ALLOWED, "Invalid fingerprint signature.\n" },
	[NN_REFUSE_BAD_OFFER] = { NN_STATUS_BAD_REQUEST, NN_CONNECT_ERROR_REMOTE_DESCRIPTION, "Unable to accept the offer.\n" },
	[NN_REFUSE_OUT_OF_MEMORY] = { NN_STATUS_SERVER_ERROR, NN_CONNECT_ERROR_CREATE_PEER, "Out of memory.\n" },
	[NN_REFUSE_NO_PEER_CONNECTION] = { NN_STATUS_SERVER_ERROR, NN_CONNECT_ERROR_CREATE_PEER, "Unable to create peer connection.\n" },
	[NN_REFUSE_NO_ANSWER] = { NN_STATUS_SERVER_ERROR, NN_CONNECT_ERROR_CREATE_ANSWER, "Unable to create the answer.\n" },
	[NN_REFUSE_NOT_FOUND] = { NN_STATUS_NOT_FOUND, NN_CONNECT_ERROR_IGNORED, "Not Found\n" }
};

#define NN_NO_CLIENT_ADDRESS_TEXT "No client address in the %s header.\n"

static void refuse(NnHttpConn *c, NnRefusal refusal)
{
	nn_http_reply(c, nn_refusals[refusal].status, "text/plain", nn_refusals[refusal].text, refusal != NN_REFUSE_NOT_FOUND);
}

static NnRefusal acl_check_address(NetherNet *nn, const nn_addr *addr)
{
	AclIp k = { addr ? ip_group(addr) : 0 };
	nn_mutex_lock(&nn->_acl_mtx);
	bool banned = addr && nn->_reject_banned && nn_ivec_find(&nn->_banned_ips, &k);
	bool full = nn->_reject_when_full && nn->_max_players > 0 && nn->_players >= nn->_max_players;
	nn_mutex_unlock(&nn->_acl_mtx);
	return banned ? NN_REFUSE_BANNED : full ? NN_REFUSE_SERVER_FULL : NN_REFUSE_NONE;
}

static bool learn_remote_address(NetherNetConnection *conn)
{
	char text[64], ip[64];
	nn_addr addr;
	if (rtcGetRemoteAddress(conn->pc, text, sizeof(text)) <= 0) {
		return true;
	}
	const char *port = strrchr(text, ':'), *start = text + (text[0] == '[');
	size_t len = (size_t)((port ? port : text + strlen(text)) - start);
	snprintf(ip, sizeof(ip), "%.*s", (int)(len && start[len - 1] == ']' ? len - 1 : len), start);
	nn_mutex_lock(&conn->nn->_events_mtx);
	snprintf(conn->remote_address, sizeof(conn->remote_address), "%s", text);
	nn_mutex_unlock(&conn->nn->_events_mtx);
	if (nn_addr_parse(ip, &addr) && acl_check_address(conn->nn, &addr) == NN_REFUSE_BANNED) {
		nn_trace("conn %llu: %s is banned", (unsigned long long)conn->id, ip);
		return false;
	}
	return true;
}

static NnRefusal acl_check_player(NetherNet *nn, const char *name)
{
	nn_mutex_lock(&nn->_acl_mtx);
	bool banned = nn->_reject_banned && acl_has_name_locked(nn, &nn->_banned_names, name);
	bool not_listed = nn->_reject_not_whitelisted && nn->_whitelist_enabled && !acl_has_name_locked(nn, &nn->_whitelist, name);
	nn_mutex_unlock(&nn->_acl_mtx);
	return banned ? NN_REFUSE_BANNED : not_listed ? NN_REFUSE_NOT_WHITELISTED : NN_REFUSE_NONE;
}

static bool fingerprint_lines_equal(nn_str a, nn_str b)
{
	if (a.len != b.len) {
		return false;
	}
	for (size_t i = 0; i < a.len; ++i) {
		char x = a.buf[i], y = b.buf[i];
		if (x >= 'a' && x <= 'z') {
			x -= 32;
		}
		if (y >= 'a' && y <= 'z') {
			y -= 32;
		}
		if (x != y) {
			return false;
		}
	}
	return true;
}

static bool remote_fingerprints_signed(int pc, nn_str signed_sdp)
{
	int size = rtcGetRemoteDescription(pc, NULL, 0);
	char *remote = size > 0 ? (char *)malloc((size_t)size) : NULL;
	if (!remote || rtcGetRemoteDescription(pc, remote, size) < 0) {
		free(remote);
		return false;
	}
	bool ok = true, any = false;
	size_t cursor = 0;
	nn_str fp;
	while (ok && next_attribute(nn_str_c(remote), "a=fingerprint:", &cursor, &fp)) {
		any = true;
		bool found = false;
		size_t signed_cursor = 0;
		nn_str sfp;
		while (!found && next_attribute(signed_sdp, "a=fingerprint:", &signed_cursor, &sfp)) {
			found = fingerprint_lines_equal(fp, sfp);
		}
		ok = found;
	}
	free(remote);
	return ok && any;
}

static bool on_http_accept(NnHttpServer *http, const nn_addr *peer, void *arg)
{
	NetherNet *nn = (NetherNet *)arg;
	bool proxied = is_trusted_proxy(nn, peer);
	bool rate_ok = proxied ? take_token(nn->_accept_buckets, NN_ACCEPT_BUCKETS, peer, NN_HTTP_PROXY_ACCEPT_BURST, NN_HTTP_PROXY_ACCEPT_PER_SEC)
			: take_token(nn->_accept_buckets, NN_ACCEPT_BUCKETS, peer, NN_HTTP_ACCEPT_BURST, NN_HTTP_ACCEPT_PER_SEC);
	return rate_ok && admit_http_connection(nn, http, peer, proxied);
}

static NnRefusal authenticate_offer(NetherNet *nn, nn_str sdp, PlayerIdentity *player, bool *verified)
{
	NnRefusal refusal = NN_REFUSE_NONE;
	char *envelope = NULL, *assertion = NULL, *fingerprints = NULL, *token = NULL;
	char json_fingerprint[2048];
	EVP_PKEY *cpk = NULL;
	nn_str header, payload, signature, raw;
	size_t cursor = 0, n = 0;
	NnIdentityError code;

	if (!next_attribute(sdp, "a=identity:", &cursor, &raw) || !raw.len || raw.len > NN_MAX_IDENTITY_SIZE) {
		return NN_REFUSE_NO_IDENTITY;
	}
	envelope = (char *)malloc(raw.len);
	if (!envelope || !(n = nn_base64_decode(raw.buf, raw.len, envelope, raw.len))) {
		refusal = NN_REFUSE_BAD_IDENTITY;
		goto done;
	}
	assertion = nn_json_str(nn_str_n(envelope, n), "$.assertion");
	fingerprints = nn_json_str(nn_str_c(assertion), "$.fingerprints");
	token = nn_json_str(nn_str_c(assertion), "$.token");
	if (!assertion || !fingerprints || !token) {
		refusal = NN_REFUSE_INCOMPLETE_IDENTITY;
		goto done;
	}

	if ((code = nn_extract_jwt(nn_str_c(token), &header, &payload, &signature))) {
		nn_trace("invalid JWT (%d)", code);
		refusal = NN_REFUSE_BAD_JWT;
		goto done;
	}
	if ((code = nn_validate_game_server_token(nn_str_c(token), header, payload, signature, player, &cpk))) {
		if (code == NN_IDENTITY_UNKNOWN_KEY) {
			atomic_store(&nn->_keys_refresh_requested, true);
		}
		if (code != NN_IDENTITY_WRONG_ALGORITHM || !nn->allow_unauthenticated) {
			nn_trace("unable to validate GameServerToken (%d)", code);
			refusal = NN_REFUSE_BAD_TOKEN;
		}
		goto done;
	}

	if ((code = nn_extract_jws(nn_str_c(fingerprints), &header, &payload, &signature))) {
		nn_trace("invalid JWS (%d)", code);
		refusal = NN_REFUSE_BAD_JWS;
		goto done;
	}
	if ((code = build_fingerprints_json(sdp, json_fingerprint, sizeof(json_fingerprint), &n))) {
		nn_trace("unable to build fingerprints (%d)", code);
		refusal = NN_REFUSE_BAD_FINGERPRINT;
		goto done;
	}
	if ((code = nn_verify_fingerprints_jws(header, signature, json_fingerprint, n, cpk))) {
		nn_trace("invalid fingerprint signature (%d)", code);
		refusal = NN_REFUSE_BAD_FINGERPRINT_SIGNATURE;
		goto done;
	}
	*verified = true;

done:
	EVP_PKEY_free(cpk);
	free(envelope);
	free(assertion);
	free(fingerprints);
	free(token);
	return refusal;
}

static void trace_refused_offer(const char *from, const PlayerIdentity *player, NnRefusal refusal)
{
	const char *text = nn_refusals[refusal].text;
	nn_trace("offer from %s (%s, xuid %s) refused: %.*s", from, player->xname, player->xid, (int)strcspn(text, "\n"), text);
}

static NnRefusal count_connection(NetherNetConnection *conn)
{
	NetherNet *nn = conn->nn;
	NnRefusal refusal = NN_REFUSE_NONE;
	nn_mutex_lock(&nn->_limits_mtx);
	NnIpCount **link = find_ip_count(nn, conn->remote_ip);
	if (!within_limits_locked(nn, *link)) {
		refusal = NN_REFUSE_TOO_MANY_CONNECTIONS;
	} else if (!atomic_load(&conn->closed)) {
		if (!*link && (*link = (NnIpCount *)calloc(1, sizeof(NnIpCount)))) {
			snprintf((*link)->ip, sizeof((*link)->ip), "%s", conn->remote_ip);
		}
		conn->ip_count = *link;
		if (!conn->ip_count) {
			refusal = NN_REFUSE_OUT_OF_MEMORY;
		} else {
			++conn->ip_count->total;
			if (!atomic_load(&conn->connected)) {
				conn->counted_pending = true;
				++conn->ip_count->pending;
				++nn->_pending;
			}
		}
	}
	nn_mutex_unlock(&nn->_limits_mtx);
	return refusal;
}

static NnRefusal accept_offer(NetherNet *nn, const Offer *in)
{
	PlayerIdentity player_identity = {0};
	char remote_ip[48];
	if (in->client) {
		ip_limit_key(in->client, remote_ip, sizeof(remote_ip));
	} else {
		snprintf(remote_ip, sizeof(remote_ip), "%s", in->reply_to.player_id);
	}
	if (!admit_offer(nn, remote_ip)) {
		return NN_REFUSE_TOO_MANY_CONNECTIONS;
	}
	NnRefusal refusal = acl_check_address(nn, in->client);
	if (refusal) {
		trace_refused_offer(remote_ip, &player_identity, refusal);
		return refusal;
	}
	if (!valid_network_id(in->network_id)) {
		return NN_REFUSE_BAD_NETWORK_ID;
	}

	size_t identity_cursor = 0;
	nn_str identity_attr;
	bool identity_verified = false;
	if (!nn->allow_unauthenticated || next_attribute(in->sdp, "a=identity:", &identity_cursor, &identity_attr)) {
		if ((refusal = authenticate_offer(nn, in->sdp, &player_identity, &identity_verified))) {
			return refusal;
		}
		if (identity_verified && (refusal = acl_check_player(nn, player_identity.xname))) {
			trace_refused_offer(remote_ip, &player_identity, refusal);
			return refusal;
		}
	}

	char *offer = strip_identity(in->sdp);
	NetherNetConnection *conn = (NetherNetConnection *)calloc(1, sizeof(NetherNetConnection));
	if (!offer || !conn) {
		free(offer);
		free(conn);
		return NN_REFUSE_OUT_OF_MEMORY;
	}
	conn->nn = nn;
	conn->identity = player_identity;
	snprintf(conn->network_id, sizeof(conn->network_id), "%.*s", (int)in->network_id.len, in->network_id.buf);
	conn->pc = NETHERNET_INVALID_RTC_VAR;
	atomic_store(&conn->reliable_dc, NETHERNET_INVALID_RTC_VAR);
	atomic_store(&conn->unreliable_dc, NETHERNET_INVALID_RTC_VAR);
	conn->reply_to = in->reply_to;
	if (in->client) {
		nn_addr_ip_port(in->client, conn->remote_address, sizeof(conn->remote_address));
	}
	snprintf(conn->remote_ip, sizeof(conn->remote_ip), "%s", remote_ip);
	conn->created_ms = nn_now_ms();
	conn->reasm_expect = -1;
	nn_mutex_init(&conn->reasm_mtx);

	rtcConfiguration config = {0};
	config.enableIceTcp = false;
	config.maxMessageSize = NN_MAX_MESSAGE_SIZE;
	config.iceServers = in->ice_servers;
	config.iceServersCount = in->ice_server_count;
	config.enableIceUdpMux = !in->ice_server_count || nn->ice_port > 0;
	if (nn->ice_port > 0 && nn->ice_port <= 65535) {
		config.portRangeBegin = config.portRangeEnd = (uint16_t)nn->ice_port;
	}
	config.disableAutoNegotiation = true;
	config.mtu = nn->mtu > 0 ? nn->mtu : 0;
	conn->pc = rtcCreatePeerConnection(&config);
	if (conn->pc < 0) {
		free(offer);
		free_connection(conn);
		return NN_REFUSE_NO_PEER_CONNECTION;
	}

	rtcSetUserPointer(conn->pc, conn);
	rtcSetStateChangeCallback(conn->pc, on_rtc_state_change);
	rtcSetIceStateChangeCallback(conn->pc, on_rtc_ice_state_change);
	rtcSetGatheringStateChangeCallback(conn->pc, on_rtc_gathering_change);
	rtcSetDataChannelCallback(conn->pc, on_rtc_data_channel);

	nn_mutex_lock(&nn->_conns_mtx);
	conn->id = ++nn->_next_connection_id;
	nn_mutex_unlock(&nn->_conns_mtx);

	if (rtcSetRemoteDescription(conn->pc, offer, "offer") < 0
		|| (identity_verified && !remote_fingerprints_signed(conn->pc, in->sdp))
		|| rtcSetLocalDescription(conn->pc, "answer") < 0
	) {
		free(offer);
		free_connection(conn);
		return NN_REFUSE_BAD_OFFER;
	}
	free(offer);

	if ((refusal = count_connection(conn))) {
		free_connection(conn);
		return refusal;
	}
	nn_mutex_lock(&nn->_conns_mtx);
	link_connection(nn, conn);
	nn_mutex_unlock(&nn->_conns_mtx);

	nn_trace("accepted offer from %s (%s), waiting for ice gathering", player_identity.xname, player_identity.xid);
	return NN_REFUSE_NONE;
}

static void handle_http_offer(NetherNet *nn, NnHttpConn *c, const NnHttpRequest *request, nn_str network_id)
{
	nn_addr client;
	if (!client_address(nn, c, request, &client)) {
		char proxy[64], message[128];
		nn_addr_ip(&c->peer, proxy, sizeof(proxy));
		nn_trace("offer through proxy %s refused: no client address in %s", proxy, real_ip_header_name(nn));
		snprintf(message, sizeof(message), NN_NO_CLIENT_ADDRESS_TEXT, real_ip_header_name(nn));
		nn_http_reply(c, NN_STATUS_BAD_REQUEST, "text/plain", message, true);
		return;
	}
	Offer offer = {0};
	offer.reply_to.http_conn_id = c->id;
	offer.client = &client;
	offer.network_id = network_id;
	offer.sdp = request->body;
	NnRefusal refusal = accept_offer(nn, &offer);
	if (refusal) {
		refuse(c, refusal);
	}
}

static bool send_signal(NetherNet *nn, const ReplyTo *to, const char *type, const char *data, size_t len)
{
	char *text = nn_signal_format(type, to->signal_id, data, len);
	bool ok = false;
	if (text && to->route == NN_ROUTE_LAN) {
		ok = nn->_lan && nn_lan_send(nn->_lan, &to->lan_peer, text);
	} else if (text) {
		ok = nn->_signaling && nn_signaling_send(nn->_signaling, to->player_id, text);
	}
	free(text);
	return ok;
}

static void refuse_signal(NetherNet *nn, const ReplyTo *to, NnRefusal refusal)
{
	char code[16];
	int len = snprintf(code, sizeof(code), "%d", (int)nn_refusals[refusal].connect_error);
	send_signal(nn, to, NN_SIGNAL_CONNECT_ERROR, code, (size_t)len);
}

static void add_remote_candidate(NetherNetConnection *conn, nn_str candidate)
{
	static const char prefix[] = "candidate:";
	const size_t prefix_len = sizeof(prefix) - 1;
	char text[512];
	if (candidate.len <= prefix_len || candidate.len >= sizeof(text) || memcmp(candidate.buf, prefix, prefix_len)
		|| memchr(candidate.buf, '\n', candidate.len) || memchr(candidate.buf, '\r', candidate.len)
		|| conn->remote_candidates >= NN_MAX_REMOTE_CANDIDATES
		|| !numeric_candidate(candidate.buf + prefix_len, candidate.len - prefix_len)
	) {
		nn_trace("conn %llu: remote candidate dropped", (unsigned long long)conn->id);
		return;
	}
	snprintf(text, sizeof(text), "%.*s", (int)candidate.len, candidate.buf);
	++conn->remote_candidates;
	nn_trace("conn %llu: remote candidate: %s", (unsigned long long)conn->id, text);
	rtcAddRemoteCandidate(conn->pc, text, NULL);
}

static void handle_signal(NetherNet *nn, Offer *offer, nn_str text)
{
	NnSignal signal;
	if (!nn_signal_parse(text, &signal)) {
		return;
	}
	offer->reply_to.signal_id = signal.connection_id;
	nn_mutex_lock(&nn->_conns_mtx);
	NetherNetConnection *conn = find_by_signal(nn, &offer->reply_to);
	if (conn && signal.type == NN_SIGNAL_CANDIDATE) {
		add_remote_candidate(conn, signal.data);
	} else if (conn && signal.type == NN_SIGNAL_ERROR) {
		nn_trace("conn %llu: the client gave up (%.*s)", (unsigned long long)conn->id, (int)signal.data.len, signal.data.buf);
		close_connection(conn);
	}
	nn_mutex_unlock(&nn->_conns_mtx);
	if (!conn && signal.type == NN_SIGNAL_OFFER) {
		offer->sdp = signal.data;
		NnRefusal refusal = accept_offer(nn, offer);
		if (refusal) {
			refuse_signal(nn, &offer->reply_to, refusal);
		}
	}
}

static bool on_lan_request(void *arg, const nn_addr *from)
{
	return take_token(((NetherNet *)arg)->_lan_buckets, NN_LAN_BUCKETS, from, NN_LAN_BURST, NN_LAN_PER_SEC);
}

static void on_lan_signal(void *arg, const NnLanPeer *from, nn_str text)
{
	NetherNet *nn = (NetherNet *)arg;
	char network_id[24];
	int len = snprintf(network_id, sizeof(network_id), "%llu", (unsigned long long)from->id);
	Offer offer = {0};
	offer.reply_to.route = NN_ROUTE_LAN;
	offer.reply_to.lan_peer = *from;
	offer.client = &from->addr;
	offer.network_id = nn_str_n(network_id, (size_t)len);
	if (take_token(nn->_lan_buckets, NN_LAN_BUCKETS, &from->addr, NN_LAN_BURST, NN_LAN_PER_SEC)) {
		handle_signal(nn, &offer, text);
	}
}

static void on_service_signal(void *arg, const NnSignalingMessage *message)
{
	NetherNet *nn = (NetherNet *)arg;
	Offer offer = {0};
	offer.reply_to.route = NN_ROUTE_SIGNALING;
	if (strlen(message->player_id) >= sizeof(offer.reply_to.player_id)) {
		return;
	}
	snprintf(offer.reply_to.player_id, sizeof(offer.reply_to.player_id), "%s", message->player_id);
	offer.network_id = nn_str_c(message->network_id);
	offer.ice_servers = message->ice_servers;
	offer.ice_server_count = message->ice_server_count;
	nn_mutex_lock(&nn->_http_mtx);
	handle_signal(nn, &offer, message->signal);
	nn_mutex_unlock(&nn->_http_mtx);
}

static void on_http_request(NnHttpConn *c, const NnHttpRequest *request, void *arg)
{
	static const char prefix[] = "/v1/join/";
	const size_t prefix_len = sizeof(prefix) - 1;
	NetherNet *nn = (NetherNet *)arg;
	if (nn_str_eq(request->method, "GET") && nn_str_eq(request->path, "/v1/join")) {
		const char *info = nn->_server_information ? nn->_server_information : nn->server_information;
		nn_http_reply(c, NN_STATUS_OK, "application/json", info ? info : "{}", false);
	} else if (nn_str_eq(request->method, "POST") && request->path.len > prefix_len && !memcmp(request->path.buf, prefix, prefix_len)) {
		handle_http_offer(nn, c, request, nn_str_n(request->path.buf + prefix_len, request->path.len - prefix_len));
	} else {
		refuse(c, NN_REFUSE_NOT_FOUND);
	}
}

static char *insert_identity(const char *sdp, const char *identity)
{
	const char *m = strstr(sdp, "\r\nm=");
	size_t at = m ? (size_t)(m - sdp) + 2 : strlen(sdp);
	size_t identity_len = strlen(identity), sdp_len = strlen(sdp);
	char *out = (char *)malloc(sdp_len + identity_len + 16);
	if (!out) {
		return NULL;
	}
	size_t k = at;
	memcpy(out, sdp, at);
	memcpy(out + k, "a=identity:", 11);
	k += 11;
	memcpy(out + k, identity, identity_len);
	k += identity_len;
	memcpy(out + k, "\r\n", 2);
	k += 2;
	memcpy(out + k, sdp + at, sdp_len - at);
	k += sdp_len - at;
	out[k] = '\0';
	return out;
}

static char *answer_with_identity(NetherNet *nn, const char *answer)
{
	char json_fingerprint[2048];
	size_t n = 0;
	if (build_fingerprints_json(nn_str_c(answer), json_fingerprint, sizeof(json_fingerprint), &n)) {
		return NULL;
	}
	char *identity = nn_build_server_identity((EVP_PKEY *)nn->_operator_key, json_fingerprint, n, nn->operator_domain, nn->operator_cpk_spki);
	if (!identity) {
		return NULL;
	}
	char *out = insert_identity(answer, identity);
	free(identity);
	return out;
}

static char *build_answer(NetherNet *nn, const NetherNetConnection *conn)
{
	char *signed_answer = NULL;
	int size = rtcGetLocalDescription(conn->pc, NULL, 0);
	char *answer = size > 0 ? (char *)malloc((size_t)size) : NULL;
	if (answer && rtcGetLocalDescription(conn->pc, answer, size) >= 0) {
		if (nn_debug_enabled()) {
			size_t cursor = 0;
			nn_str cand;
			while (next_attribute(nn_str_c(answer), "a=candidate:", &cursor, &cand)) {
				nn_trace("conn %llu: local candidate: %.*s", (unsigned long long)conn->id, (int)cand.len, cand.buf);
			}
		}
		char *advertised = add_advertised_candidates(nn, answer);
		signed_answer = answer_with_identity(nn, advertised ? advertised : answer);
		free(advertised);
	}
	free(answer);
	return signed_answer;
}

static char *without_candidates(const char *sdp)
{
	size_t n = 0;
	char *out = (char *)malloc(strlen(sdp) + 1);
	while (out && *sdp) {
		size_t len = strcspn(sdp, "\n");
		len += sdp[len] == '\n';
		if (strncmp(sdp, "a=candidate:", 12) && strncmp(sdp, "a=end-of-candidates", 19)) {
			memcpy(out + n, sdp, len);
			n += len;
		}
		sdp += len;
	}
	if (out) {
		out[n] = '\0';
	}
	return out;
}

static bool format_candidate(nn_str candidate, nn_str ufrag, int network, char *out, size_t out_size)
{
	nn_str foundation, component, protocol, rest;
	if (!nn_str_split(candidate, ' ', &foundation, &rest) || !nn_str_split(rest, ' ', &component, &rest) || !nn_str_split(rest, ' ', &protocol, &rest) || !nn_str_ieq(protocol, "udp")) {
		return false;
	}
	int n = snprintf(out, out_size, "candidate:%.*s %.*s udp %.*s generation 0 ufrag %.*s network-id %d network-cost 0", (int)foundation.len, foundation.buf, (int)component.len, component.buf, (int)rest.len, rest.buf, (int)ufrag.len, ufrag.buf, network);
	return n > 0 && (size_t)n < out_size;
}

static bool send_signal_answer(NetherNet *nn, const ReplyTo *to, const char *answer)
{
	nn_str sdp = nn_str_c(answer), ufrag = {0}, candidate;
	size_t cursor = 0;
	char *bare = without_candidates(answer);
	bool ok = bare && next_attribute(sdp, "a=ice-ufrag:", &cursor, &ufrag) && send_signal(nn, to, NN_SIGNAL_CONNECT_RESPONSE, bare, strlen(bare));
	free(bare);
	cursor = 0;
	for (int network = 1; ok && next_attribute(sdp, "a=candidate:", &cursor, &candidate); ++network) {
		char line[512];
		if (format_candidate(candidate, ufrag, network, line, sizeof(line))) {
			ok = send_signal(nn, to, NN_SIGNAL_CANDIDATE_ADD, line, strlen(line));
		}
	}
	return ok;
}

static bool send_answer(NetherNet *nn, const NetherNetConnection *conn)
{
	const ReplyTo *to = &conn->reply_to;
	NnHttpConn *c = to->route == NN_ROUTE_HTTP ? nn_http_find(nn->_http, to->http_conn_id) : NULL;
	if (to->route == NN_ROUTE_HTTP && !c) {
		return false;
	}
	char *answer = build_answer(nn, conn);
	bool ok = answer != NULL;
	if (ok && c) {
		nn_http_reply(c, NN_STATUS_OK, "application/sdp", answer, false);
	} else if (ok) {
		ok = send_signal_answer(nn, to, answer);
	} else if (c) {
		refuse(c, NN_REFUSE_NO_ANSWER);
	} else {
		refuse_signal(nn, to, NN_REFUSE_NO_ANSWER);
	}
	free(answer);
	return ok;
}

static bool answer_ready(const NetherNetConnection *conn)
{
	return atomic_load(&conn->gathered) || (conn->reply_to.route == NN_ROUTE_SIGNALING && nn_now_ms() - conn->created_ms >= NN_MAX_GATHERING_MS);
}

static void send_ready_answers(NetherNet *nn)
{
	nn_mutex_lock(&nn->_conns_mtx);
	NetherNetConnection **link = &nn->_unanswered;
	while (*link) {
		NetherNetConnection *conn = *link;
		bool closed = atomic_load(&conn->closed);
		if (!closed && !answer_ready(conn)) {
			link = &conn->unanswered_next;
			continue;
		}
		*link = conn->unanswered_next;
		if (!closed && !send_answer(nn, conn)) {
			close_connection(conn);
		}
	}
	nn_mutex_unlock(&nn->_conns_mtx);
}

static bool ready_to_close(NetherNetConnection *conn, uint64_t now)
{
	if (!conn->drain_sent_ms && rtcGetBufferedAmount(atomic_load(&conn->reliable_dc)) <= 0) {
		conn->drain_sent_ms = now;
	}
	return (conn->drain_sent_ms && now - conn->drain_sent_ms >= NN_DRAIN_GRACE_MS) || now + NN_DRAIN_CLOSE_MS >= conn->drain_deadline;
}

static bool close_drained(NetherNet *nn)
{
	uint64_t now = nn_now_ms();
	nn_mutex_lock(&nn->_conns_mtx);
	NetherNetConnection **link = &nn->_draining;
	while (*link) {
		NetherNetConnection *conn = *link;
		if (ready_to_close(conn, now)) {
			*link = conn->draining_next;
			rtcClosePeerConnection(conn->pc);
		} else {
			link = &conn->draining_next;
		}
	}
	bool left = nn->_draining != NULL;
	nn_mutex_unlock(&nn->_conns_mtx);
	return left;
}

static void start_drain(NetherNet *nn, NetherNetConnection *conn)
{
	conn->drain = true;
	conn->drain_deadline = nn_now_ms() + NN_DRAIN_TIMEOUT_MS;
	conn->draining_next = nn->_draining;
	nn->_draining = conn;
}

static bool http_worker_step(NetherNet *nn)
{
	nn_mutex_lock(&nn->_http_mtx);
	bool running = nn->_worker_running;
	if (running) {
		nn_http_server_poll(nn->_http);
		if (nn->_lan) {
			const NnLanHandler handler = { on_lan_request, on_lan_signal, nn };
			nn_lan_poll(nn->_lan, &handler);
		}
		send_ready_answers(nn);
		close_drained(nn);
	}
	nn_mutex_unlock(&nn->_http_mtx);
	return running;
}

static NN_THREAD_RETURN http_worker(void *arg)
{
	while (http_worker_step((NetherNet *)arg)) {
		nn_thread_sleep_ms(1);
	}
	return 0;
}

static const char *const nn_issuers[MAX_ISSUERS_NUM] = {
	NN_MINECRAFT_ISSUER
};

static NN_THREAD_RETURN key_refresher(void *arg)
{
	NetherNet *nn = (NetherNet *)arg;
	uint64_t last_success = nn_now_ms(), last_attempt = last_success;
	while (!atomic_load(&nn->_stopping)) {
		nn_thread_sleep_ms(100);
		uint64_t now = nn_now_ms(), gap = NN_KEYS_REFRESH_MIN_GAP_MS;
		for (size_t i = 0; i < MAX_ISSUERS_NUM; i++) {
			if (!nn_issuer_trusted(nn_issuers[i])) {
				gap = NN_KEYS_FIRST_FETCH_GAP_MS;
			}
		}
		if (!(now - last_success >= NN_KEYS_REFRESH_INTERVAL_MS || atomic_load(&nn->_keys_refresh_requested))
			|| now - last_attempt < gap
		) {
			continue;
		}
		last_attempt = now;
		atomic_store(&nn->_keys_refresh_requested, false);
		bool all_refreshed = true;
		for (size_t i = 0; i < MAX_ISSUERS_NUM; i++) {
			if (nn_refresh_issuer(nn, nn_issuers[i])) {
				nn_trace("refreshed the signing keys of %s", nn_issuers[i]);
			} else {
				nn_trace("refreshing the signing keys of %s failed, keeping the old ones", nn_issuers[i]);
				all_refreshed = false;
			}
		}
		if (all_refreshed) {
			last_success = now;
		}
	}
	return 0;
}

static void peer_init_unwind(NetherNet *nn)
{
	free(nn->_http);
	nn->_http = NULL;
	nn_ivec_destroy(&nn->_banned_names);
	nn_ivec_destroy(&nn->_banned_ips);
	nn_ivec_destroy(&nn->_whitelist);
	nn_mutex_destroy(&nn->_acl_mtx);
	nn_mutex_destroy(&nn->_events_mtx);
	nn_mutex_destroy(&nn->_limits_mtx);
	nn_mutex_destroy(&nn->_conns_mtx);
	nn_mutex_destroy(&nn->_http_mtx);
}

NetherNetResult nn_peer_init(NetherNet *nn)
{
	if (!nn) {
		return NN_NN_INVALID;
	}
	if (nn->_initialized) {
		return NN_ALREADY_INITIALIZED;
	}

	nn_mutex_init(&nn->_http_mtx);
	nn_mutex_init(&nn->_conns_mtx);
	nn_mutex_init(&nn->_events_mtx);
	nn_mutex_init(&nn->_limits_mtx);
	nn->_pending = 0;
	memset(nn->_ip_buckets, 0, sizeof(nn->_ip_buckets));
	nn->_conns = NULL;
	memset(nn->_conn_buckets, 0, sizeof(nn->_conn_buckets));
	memset(nn->_signal_buckets, 0, sizeof(nn->_signal_buckets));
	nn->_unanswered = NULL;
	nn->_draining = NULL;
	nn->_next_connection_id = 0;
	nn->_events_head = nn->_events_tail = NULL;
	nn->_events_bytes = 0;
	atomic_store(&nn->_inbound_bytes, 0);
	memset(nn->_accept_buckets, 0, sizeof(nn->_accept_buckets));
	memset(nn->_lan_buckets, 0, sizeof(nn->_lan_buckets));
	nn->_lan = NULL;
	nn->_signaling = NULL;
	nn_mutex_init(&nn->_acl_mtx);
	nn_ivec_new(&nn->_banned_names, sizeof(AclName));
	nn_ivec_new(&nn->_banned_ips, sizeof(AclIp));
	nn_ivec_new(&nn->_whitelist, sizeof(AclName));
	nn->_name_seed = nn_ivec_rnd_seed();
	nn->_whitelist_enabled = nn->_reject_banned = nn->_reject_not_whitelisted = nn->_reject_when_full = false;
	nn->_players = nn->_max_players = 0;
	nn->_refresh_started = false;
	nn->_listening = false;
	atomic_store(&nn->_starting, false);
	atomic_store(&nn->_stopping, false);
	atomic_store(&nn->_keys_refresh_requested, false);

	nn->_http = (NnHttpServer *)calloc(1, sizeof(NnHttpServer));
	if (!nn->_http || !nn_http_server_init(nn->_http)) {
		peer_init_unwind(nn);
		return NN_HTTP_THREAD_CREATION_FAIL;
	}
	nn->_http->on_accept = on_http_accept;
	nn->_http->on_request = on_http_request;
	nn->_http->arg = nn;
	nn->_http->max_body = NN_HTTP_MAX_REQUEST_SIZE;
	nn->_http->lifetime_ms = NN_HTTP_CONN_LIFETIME_MS;
	static atomic_flag logs_configured = ATOMIC_FLAG_INIT;
	if (!atomic_flag_test_and_set(&logs_configured)) {
#ifdef _DEBUG
		rtcInitLogger(RTC_LOG_DEBUG, NULL);
#else
		const char *debug = getenv("NN_DEBUG");
		if (debug && (!strcmp(debug, "2") || !strcmp(debug, "3"))) {
			rtcInitLogger(debug[0] == '3' ? RTC_LOG_VERBOSE : RTC_LOG_DEBUG, NULL);
		}
#endif
	}
	rtcPreload();
	nn->_worker_running = true;
	if (nn_thread_create(&nn->_worker_thread, http_worker, (void *)nn)) {
		nn->_worker_running = false;
		nn_http_server_free(nn->_http);
		peer_init_unwind(nn);
		return NN_HTTP_THREAD_CREATION_FAIL;
	}

	nn->_initialized = true;
	return NN_SUCCESS;
}

typedef struct
{
	nn_addr addr;
	bool https;
} ListenAddress;

static bool parse_listen_urls(const char *urls, ListenAddress *out, size_t max, size_t *count)
{
	nn_str item;
	bool https = false;
	*count = 0;
	while (next_list_item(&urls, &item)) {
		char text[300];
		NnUrl url;
		nn_str scheme, rest;
		nn_str_split(item, '/', &scheme, &rest);
		int n = snprintf(text, sizeof(text), "%s%.*s", rest.len ? "" : https ? "https://" : "http://", (int)(item.len < sizeof(text) ? item.len : sizeof(text)), item.buf);
		if (*count >= max || n < 0 || (size_t)n >= sizeof(text) || !nn_url_parse(text, &url) || (url.path[0] && strcmp(url.path, "/"))) {
			return false;
		}
		const char *host = !url.host[0] ? "0.0.0.0" : !strcmp(url.host, "localhost") ? "127.0.0.1" : url.host;
		ListenAddress *a = out + *count;
		if (!nn_addr_parse(host, &a->addr)) {
			return false;
		}
		a->addr.port = url.port;
		a->https = https = url.https;
		++*count;
	}
	return *count > 0;
}

static bool open_listeners(NnHttpServer *http, const ListenAddress *list, size_t count)
{
	static const uint8_t any[16] = {0};
	for (size_t i = 0; i < count; ++i) {
		const nn_addr *addr = &list[i].addr;
		bool add_v4 = addr->is_ip6 && !memcmp(addr->ip, any, sizeof(any));
		for (size_t k = 0; k < count && add_v4; ++k) {
			add_v4 = list[k].addr.is_ip6 || list[k].addr.port != addr->port;
		}
		NnHttpListenResult r = nn_http_server_listen(http, addr, list[i].https);
		if (r == NN_HTTP_LISTEN_FAILED || (r == NN_HTTP_LISTEN_NO_FAMILY && !add_v4)) {
			return false;
		}
		if (add_v4) {
			nn_addr v4 = {0};
			v4.port = addr->port;
			if (nn_http_server_listen(http, &v4, list[i].https) != NN_HTTP_LISTEN_OK) {
				return false;
			}
		}
	}
	return true;
}

static NetherNetResult startup_claimed(NetherNet *nn, const char *urls)
{
	ListenAddress listen_list[NN_HTTP_MAX_LISTENERS / 2];
	size_t listen_count = 0;
	if (nn->_listening) {
		return NN_ALREADY_INITIALIZED;
	}
	if (!parse_listen_urls(urls, listen_list, NN_HTTP_MAX_LISTENERS / 2, &listen_count)) {
		return NN_INVALID_ARGS;
	}

	EVP_PKEY_free((EVP_PKEY *)nn->_operator_key);
	nn->_operator_key = NULL;
	nn_mutex_lock(&nn->_http_mtx);
	bool options_ok = load_network_options(nn);
	nn_mutex_unlock(&nn->_http_mtx);
	if (!options_ok) {
		return NN_INVALID_ARGS;
	}
	nn->_operator_key = nn_load_operator_key(nn->operator_key_path ? nn->operator_key_path : "operator_key.pem");
	if (!nn->_operator_key) {
		return NN_OPERATOR_KEY_FAIL;
	}

	if (!ensure_ca_store(nn) && !nn->allow_unauthenticated) {
		return NN_CA_STORE_FAIL;
	}

	for (size_t i = 0; i < MAX_ISSUERS_NUM; i++) {
		if (!nn_trust_issuer(nn, nn_issuers[i])) {
			nn_trace("failed to trust the issuer: %s", nn_issuers[i]);
			if (!nn->allow_unauthenticated) {
				return NN_TISS_FAILED;
			}
			atomic_store(&nn->_keys_refresh_requested, true);
		}
	}

	bool https = false;
	for (size_t i = 0; i < listen_count; ++i) {
		https = https || listen_list[i].https;
	}
	if (https || nn->tls_cert_path || nn->tls_key_path) {
		if (!https || !nn->tls_cert_path || !nn->tls_key_path) {
			return NN_INVALID_ARGS;
		}
		nn_mutex_lock(&nn->_http_mtx);
		bool tls_ok = nn_http_server_tls(nn->_http, nn->tls_cert_path, nn->tls_key_path);
		nn_mutex_unlock(&nn->_http_mtx);
		if (!tls_ok) {
			return NN_TLS_FAIL;
		}
	}

	if (!nn->_refresh_started) {
		if (nn_thread_create(&nn->_refresh_thread, key_refresher, (void *)nn)) {
			return NN_HTTP_THREAD_CREATION_FAIL;
		}
		nn->_refresh_started = true;
	}

	nn_mutex_lock(&nn->_http_mtx);
	bool listening = open_listeners(nn->_http, listen_list, listen_count);
	if (!listening) {
		nn_http_server_close_listeners(nn->_http);
	}
	nn_mutex_unlock(&nn->_http_mtx);
	if (!listening) {
		return NN_LISTEN_FAIL;
	}
	nn->_listening = true;
	return NN_SUCCESS;
}

NetherNetResult nn_startup(NetherNet *nn, const char *server_url)
{
	if (!nn) {
		return NN_NN_INVALID;
	}
	if (!nn->_initialized) {
		return NN_NOT_INITIALIZED;
	}
	if (!server_url) {
		return NN_INVALID_ARGS;
	}
	if (atomic_exchange(&nn->_starting, true)) {
		return NN_ALREADY_INITIALIZED;
	}
	NetherNetResult result = startup_claimed(nn, server_url);
	atomic_store(&nn->_starting, false);
	return result;
}

static int32_t info_number(nn_str json, const char *path)
{
	double value = 0;
	return nn_json_num(json, path, &value) && value >= INT32_MIN && value <= INT32_MAX ? (int32_t)value : 0;
}

static bool update_lan_server(NetherNet *nn, NnLan *lan)
{
	const char *info = nn->_server_information ? nn->_server_information : nn->server_information;
	nn_str json = nn_str_c(info ? info : "{}");
	char *name = nn_json_str(json, "$.name"), *level = nn_json_str(json, "$.level"), *version = nn_json_str(json, "$.version");
	NnLanServer server = {0};
	server.name = name;
	server.level = level;
	server.version = version;
	server.protocol = info_number(json, "$.protocol");
	server.players = info_number(json, "$.players");
	server.max_players = info_number(json, "$.maxPlayers");
	server.game_type = info_number(json, "$.gameType");
	server.accepts_online_auth = true;
	server.accepts_self_signed_auth = nn->allow_unauthenticated;
	bool ok = nn_lan_set_server(lan, &server);
	free(name);
	free(level);
	free(version);
	return ok;
}

NetherNetResult nn_lan_start(NetherNet *nn, uint16_t port)
{
	if (!nn) {
		return NN_NN_INVALID;
	}
	if (!nn->_initialized || !nn->_listening) {
		return NN_NOT_INITIALIZED;
	}
	NetherNetResult result = NN_SUCCESS;
	NnLan *lan = NULL;
	nn_mutex_lock(&nn->_http_mtx);
	if (nn->_lan) {
		result = NN_ALREADY_INITIALIZED;
	} else if (!(lan = nn_lan_open(port ? port : NN_LAN_DEFAULT_PORT))) {
		result = NN_LISTEN_FAIL;
	} else if (!update_lan_server(nn, lan)) {
		nn_lan_free(lan);
		result = NN_INVALID_ARGS;
	} else {
		nn->_lan = lan;
	}
	nn_mutex_unlock(&nn->_http_mtx);
	return result;
}

void nn_lan_stop(NetherNet *nn)
{
	if (!nn || !nn->_initialized) {
		return;
	}
	nn_mutex_lock(&nn->_http_mtx);
	nn_lan_free(nn->_lan);
	nn->_lan = NULL;
	nn_mutex_unlock(&nn->_http_mtx);
}

NetherNetResult nn_signaling_start(NetherNet *nn, const NetherNetSignalingConfig *config)
{
	if (!nn) {
		return NN_NN_INVALID;
	}
	if (!nn->_initialized || !nn->_listening) {
		return NN_NOT_INITIALIZED;
	}
	if (!config || !config->url || !config->token || !config->network_id || !valid_network_id(nn_str_c(config->network_id))) {
		return NN_INVALID_ARGS;
	}
	if (nn_signaling_status(nn) >= NN_SIGNALING_UNAUTHORIZED) {
		nn_signaling_stop(nn);
	}
	ensure_ca_store(nn);
	NetherNetResult result = NN_SUCCESS;
	nn_mutex_lock(&nn->_http_mtx);
	if (nn->_signaling) {
		result = NN_ALREADY_INITIALIZED;
	} else if (!(nn->_signaling = nn_signaling_open(config, (X509_STORE *)nn->_ca_store, on_service_signal, nn))) {
		result = NN_HTTP_THREAD_CREATION_FAIL;
	}
	nn_mutex_unlock(&nn->_http_mtx);
	return result;
}

void nn_signaling_stop(NetherNet *nn)
{
	if (!nn || !nn->_initialized) {
		return;
	}
	nn_mutex_lock(&nn->_http_mtx);
	NnSignaling *signaling = nn->_signaling;
	nn->_signaling = NULL;
	nn_mutex_unlock(&nn->_http_mtx);
	nn_signaling_close(signaling);
}

NetherNetSignalingStatus nn_signaling_status(NetherNet *nn)
{
	NetherNetSignalingStatus status = NN_SIGNALING_OFF;
	if (nn && nn->_initialized) {
		nn_mutex_lock(&nn->_http_mtx);
		if (nn->_signaling) {
			status = nn_signaling_get_status(nn->_signaling);
		}
		nn_mutex_unlock(&nn->_http_mtx);
	}
	return status;
}

bool nn_set_server_information(NetherNet *nn, const char *json)
{
	if (!nn || !nn->_initialized || !json) {
		return false;
	}
	size_t len = strlen(json);
	char *copy = (char *)malloc(len + 1);
	if (!copy) {
		return false;
	}
	memcpy(copy, json, len + 1);
	nn_mutex_lock(&nn->_http_mtx);
	char *old = nn->_server_information;
	nn->_server_information = copy;
	if (nn->_lan) {
		update_lan_server(nn, nn->_lan);
	}
	nn_mutex_unlock(&nn->_http_mtx);
	free(old);
	return true;
}

bool nn_update_cycle(NetherNet *nn)
{
	if (!nn || !nn->_initialized) {
		return false;
	}

	NetherNetConnection *dead = NULL;
	uint64_t now = nn_now_ms();
	nn_mutex_lock(&nn->_conns_mtx);
	NetherNetConnection **link = &nn->_conns;
	while (*link) {
		NetherNetConnection *conn = *link;
		if (!atomic_load(&conn->pinned) && !atomic_load(&conn->connected) && now > conn->created_ms && now - conn->created_ms > (uint64_t)NN_HANDSHAKE_TIMEOUT_SEC * 1000) {
			close_connection(conn);
		}
		if (atomic_load(&conn->closed) && conn->drain && !atomic_load(&conn->pc_closed)) {
			if (now < conn->drain_deadline) {
				link = &conn->next;
				continue;
			}
			nn_trace("conn %llu: the peer did not confirm the last messages in time", (unsigned long long)conn->id);
		}
		if (atomic_load(&conn->closed) && !atomic_load(&conn->pinned)) {
			*link = conn->next;
			unlink_lookups(nn, conn);
			conn->next = dead;
			dead = conn;
		} else {
			link = &conn->next;
		}
	}
	nn_mutex_unlock(&nn->_conns_mtx);

	while (dead) {
		NetherNetConnection *next = dead->next;
		free_connection(dead);
		dead = next;
	}
	return true;
}

bool nn_poll_event(NetherNet *nn, NetherNetEvent *out)
{
	if (!nn || !out || !nn->_initialized) {
		return false;
	}
	nn_mutex_lock(&nn->_conns_mtx);
	nn_mutex_lock(&nn->_events_mtx);
	NetherNetEvent *ev = nn->_events_head;
	if (ev) {
		nn->_events_head = ev->_next;
		if (!nn->_events_head) {
			nn->_events_tail = NULL;
		}
		if (ev->type == NN_EVENT_DATA) {
			size_t cost = ev->len + sizeof(NetherNetEvent);
			nn->_events_bytes -= cost;
			NetherNetConnection *conn = find_connection(nn, ev->connection_id);
			if (conn) {
				conn->queued_bytes -= cost;
			}
		}
	}
	nn_mutex_unlock(&nn->_events_mtx);
	nn_mutex_unlock(&nn->_conns_mtx);
	if (!ev) {
		return false;
	}
	*out = *ev;
	out->_next = NULL;
	free(ev);
	return true;
}

void nn_free_event(NetherNetEvent *ev)
{
	if (ev) {
		free(ev->data);
		ev->data = NULL;
		ev->len = 0;
	}
}

NetherNetResult nn_send(NetherNet *nn, uint64_t connection_id, const void *data, size_t len, NetherNetChannel channel)
{
	if (!nn || !data || !len) {
		return NN_INVALID_ARGS;
	}

	NetherNetResult result = NN_SUCCESS;
	uint8_t *frame = NULL;
	nn_mutex_lock(&nn->_conns_mtx);
	NetherNetConnection *conn = find_connection(nn, connection_id);
	if (!conn || atomic_load(&conn->closed)) {
		result = NN_CONNECTION_NOT_FOUND;
		goto done;
	}
	if (!atomic_load(&conn->connected)) {
		result = NN_CONNECTION_NOT_READY;
		goto done;
	}

	int dc = channel == NN_CHANNEL_UNRELIABLE ? atomic_load(&conn->unreliable_dc) : atomic_load(&conn->reliable_dc);
	int remote_max = rtcGetRemoteMaxMessageSize(conn->pc);
	size_t max = remote_max > 1 && remote_max < NN_MAX_MESSAGE_SIZE ? (size_t)remote_max : NN_MAX_MESSAGE_SIZE;
	size_t chunk = max - 1;
	size_t count = (len + chunk - 1) / chunk;

	if ((channel == NN_CHANNEL_UNRELIABLE && count > 1) || count > 256 || len > NN_MAX_REASSEMBLY_SIZE) {
		result = NN_MESSAGE_TOO_LARGE;
		goto done;
	}

	int buffered = rtcGetBufferedAmount(dc);
	if (buffered < 0 || (size_t)buffered + len > NN_MAX_SEND_BUFFERED) {
		nn_trace("conn %llu: send buffer limit reached (%d bytes queued), closing", (unsigned long long)conn->id, buffered);
		close_connection(conn);
		result = NN_SEND_FAIL;
		goto done;
	}

	frame = (uint8_t *)malloc((len < chunk ? len : chunk) + 1);
	if (!frame) {
		result = NN_SEND_FAIL;
		goto done;
	}

	nn_trace("conn %llu: send %s len %zu in %zu segment(s), remote max %d", (unsigned long long)conn->id, channel == NN_CHANNEL_UNRELIABLE ? "unreliable" : "reliable", len, count, remote_max);
	for (size_t i = 0; i < count; ++i) {
		size_t off = i * chunk;
		size_t slice = len - off < chunk ? len - off : chunk;
		frame[0] = (uint8_t)(count - 1 - i);
		memcpy(frame + 1, (const uint8_t *)data + off, slice);
		if (rtcSendMessage(dc, (const char *)frame, (int)(slice + 1)) < 0) {
			nn_trace("conn %llu: send of segment %zu/%zu failed", (unsigned long long)conn->id, i + 1, count);
			result = NN_SEND_FAIL;
			break;
		}
	}

done:
	nn_mutex_unlock(&nn->_conns_mtx);
	free(frame);
	return result;
}

NetherNetResult nn_disconnect(NetherNet *nn, uint64_t connection_id)
{
	if (!nn) {
		return NN_NN_INVALID;
	}
	nn_mutex_lock(&nn->_conns_mtx);
	NetherNetConnection *conn = find_connection(nn, connection_id);
	if (conn) {
		if (atomic_load(&conn->connected) && !atomic_load(&conn->closed)) {
			start_drain(nn, conn);
		}
		close_connection(conn);
	}
	nn_mutex_unlock(&nn->_conns_mtx);
	return conn ? NN_SUCCESS : NN_CONNECTION_NOT_FOUND;
}

static void drain_all(NetherNet *nn)
{
	for (NetherNetConnection *conn = nn->_conns; conn; conn = conn->next) {
		if (atomic_load(&conn->connected) && !atomic_exchange(&conn->closed, true)) {
			start_drain(nn, conn);
		}
	}
	while (close_drained(nn)) {
		nn_thread_sleep_ms(1);
	}
	for (NetherNetConnection *conn = nn->_conns; conn; conn = conn->next) {
		while (conn->drain && !atomic_load(&conn->pc_closed) && nn_now_ms() < conn->drain_deadline) {
			nn_thread_sleep_ms(1);
		}
	}
}

NetherNetResult nn_destroy(NetherNet *nn)
{
	if (!nn) {
		return NN_NN_INVALID;
	}
	if (!nn->_initialized) {
		return NN_NOT_INITIALIZED;
	}

	atomic_store(&nn->_stopping, true);
	nn_signaling_stop(nn);
	if (nn->_refresh_started) {
		nn_thread_join(nn->_refresh_thread);
		nn->_refresh_started = false;
	}
	nn_mutex_lock(&nn->_http_mtx);
	nn->_worker_running = false;
	nn_mutex_unlock(&nn->_http_mtx);
	nn_thread_join(nn->_worker_thread);
	nn_http_server_free(nn->_http);
	free(nn->_http);
	nn->_http = NULL;
	nn_lan_free(nn->_lan);
	nn->_lan = NULL;

	drain_all(nn);
	NetherNetConnection *conn = nn->_conns;
	nn->_conns = nn->_unanswered = nn->_draining = NULL;
	memset(nn->_conn_buckets, 0, sizeof(nn->_conn_buckets));
	memset(nn->_signal_buckets, 0, sizeof(nn->_signal_buckets));
	while (conn) {
		NetherNetConnection *next = conn->next;
		free_connection(conn);
		conn = next;
	}

	NetherNetEvent *ev = nn->_events_head;
	nn->_events_head = nn->_events_tail = NULL;
	while (ev) {
		NetherNetEvent *next = ev->_next;
		free(ev->data);
		free(ev);
		ev = next;
	}

	free(nn->_server_information);
	nn->_server_information = NULL;

	EVP_PKEY_free((EVP_PKEY *)nn->_operator_key);
	nn->_operator_key = NULL;
	X509_STORE_free((X509_STORE *)nn->_ca_store);
	nn->_ca_store = NULL;
	free(nn->_advertise);
	nn->_advertise = NULL;
	nn->_advertise_count = 0;
	free(nn->_proxies);
	nn->_proxies = NULL;
	nn->_proxy_count = 0;

	nn_ivec_destroy(&nn->_banned_names);
	nn_ivec_destroy(&nn->_banned_ips);
	nn_ivec_destroy(&nn->_whitelist);
	nn_mutex_destroy(&nn->_acl_mtx);
	nn_mutex_destroy(&nn->_events_mtx);
	nn_mutex_destroy(&nn->_limits_mtx);
	nn_mutex_destroy(&nn->_conns_mtx);
	nn_mutex_destroy(&nn->_http_mtx);
	nn->_initialized = false;
	nn->_listening = false;
	return NN_DESTROY_SUCCESS;
}

char *nn_query(NetherNet *nn, const char *url)
{
	if (!nn || !nn->_initialized || !url) {
		return NULL;
	}
	char full[512];
	if ((size_t)snprintf(full, sizeof(full), "%s/v1/join", url) >= sizeof(full)) {
		return NULL;
	}
	return nn_http_get(nn, full);
}

static int remaining_ms(uint64_t deadline)
{
	uint64_t now = nn_now_ms();
	return now >= deadline ? 0 : (int)(deadline - now);
}

static bool fingerprints_equal(const char *a, const char *b)
{
	size_t n = strlen(a);
	if (n != strlen(b)) {
		return false;
	}
	for (size_t i = 0; i < n; ++i) {
		char x = a[i], y = b[i];
		if (x >= 'a' && x <= 'z') {
			x -= 32;
		}
		if (y >= 'a' && y <= 'z') {
			y -= 32;
		}
		if (x != y) {
			return false;
		}
	}
	return true;
}

typedef struct
{
	nn_mutex_t mtx;
	uint64_t signal_id;
	char *answer;
	bool refused;
	char *candidates[NN_MAX_REMOTE_CANDIDATES];
	int candidate_count;
	int candidates_used;
} ServerSignals;

static char *copy_str(nn_str text)
{
	char *out = (char *)malloc(text.len + 1);
	if (out) {
		memcpy(out, text.buf, text.len);
		out[text.len] = '\0';
	}
	return out;
}

static void on_server_signal(void *arg, const NnSignalingMessage *message)
{
	ServerSignals *signals = (ServerSignals *)arg;
	NnSignal signal;
	if (!nn_signal_parse(message->signal, &signal) || signal.connection_id != signals->signal_id) {
		return;
	}
	nn_mutex_lock(&signals->mtx);
	if (signal.type == NN_SIGNAL_ANSWER && !signals->answer) {
		signals->answer = copy_str(signal.data);
	} else if (signal.type == NN_SIGNAL_CANDIDATE && signals->candidate_count < NN_MAX_REMOTE_CANDIDATES) {
		char *candidate = copy_str(signal.data);
		if (candidate) {
			signals->candidates[signals->candidate_count++] = candidate;
		}
	} else if (signal.type == NN_SIGNAL_ERROR) {
		nn_trace("the server refused the offer (%.*s)", (int)signal.data.len, signal.data.buf);
		signals->refused = true;
	}
	nn_mutex_unlock(&signals->mtx);
}

static void add_server_candidates(NetherNetConnection *conn, ServerSignals *signals)
{
	nn_mutex_lock(&signals->mtx);
	while (signals->candidates_used < signals->candidate_count) {
		add_remote_candidate(conn, nn_str_c(signals->candidates[signals->candidates_used++]));
	}
	nn_mutex_unlock(&signals->mtx);
}

static bool send_client_signal(NnSignaling *signaling, const char *server_id, const ServerSignals *signals, const char *type, const char *data)
{
	char *text = nn_signal_format(type, signals->signal_id, data, strlen(data));
	bool ok = text && nn_signaling_send(signaling, server_id, text);
	free(text);
	return ok;
}

static bool send_signal_offer(NnSignaling *signaling, const char *server_id, const ServerSignals *signals, const char *offer)
{
	nn_str sdp = nn_str_c(offer), ufrag = {0}, candidate;
	size_t cursor = 0;
	char *bare = without_candidates(offer);
	bool ok = bare && next_attribute(sdp, "a=ice-ufrag:", &cursor, &ufrag) && send_client_signal(signaling, server_id, signals, NN_SIGNAL_CONNECT_REQUEST, bare);
	free(bare);
	cursor = 0;
	for (int network = 1; ok && next_attribute(sdp, "a=candidate:", &cursor, &candidate); ++network) {
		char line[512];
		if (format_candidate(candidate, ufrag, network, line, sizeof(line))) {
			ok = send_client_signal(signaling, server_id, signals, NN_SIGNAL_CANDIDATE_ADD, line);
		}
	}
	return ok;
}

static NetherNetResult exchange_signals(NnSignaling *signaling, const char *server_id, ServerSignals *signals, const char *offer, uint64_t deadline, char **answer)
{
	NetherNetSignalingStatus status;
	while ((status = nn_signaling_get_status(signaling)) == NN_SIGNALING_CONNECTING) {
		if (!remaining_ms(deadline)) {
			return NN_TIMEOUT;
		}
		nn_thread_sleep_ms(5);
	}
	if (status != NN_SIGNALING_CONNECTED || !send_signal_offer(signaling, server_id, signals, offer)) {
		return NN_SIGNALING_FAIL;
	}
	while (true) {
		nn_mutex_lock(&signals->mtx);
		bool refused = signals->refused;
		*answer = signals->answer;
		signals->answer = NULL;
		nn_mutex_unlock(&signals->mtx);
		if (*answer) {
			return NN_SUCCESS;
		}
		if (refused) {
			return NN_SERVER_REJECTED;
		}
		if (nn_signaling_get_status(signaling) != NN_SIGNALING_CONNECTED) {
			return NN_SIGNALING_FAIL;
		}
		if (!remaining_ms(deadline)) {
			return NN_TIMEOUT;
		}
		nn_thread_sleep_ms(5);
	}
}

NetherNetResult nn_client_connect(NetherNet *nn, const NetherNetClientConfig *cfg, uint64_t *connection_id, char *fingerprint_out, size_t fingerprint_size)
{
	if (!nn) {
		return NN_NN_INVALID;
	}
	if (!nn->_initialized) {
		return NN_NOT_INITIALIZED;
	}
	if (!cfg || !connection_id || (cfg->game_server_token && !cfg->client_key_pem)) {
		return NN_INVALID_ARGS;
	}
	if (cfg->signaling ? !cfg->signaling->url || !cfg->signaling->token || !cfg->server_network_id || !valid_network_id(nn_str_c(cfg->server_network_id)) : !cfg->server_url) {
		return NN_INVALID_ARGS;
	}
	if (fingerprint_out && fingerprint_size) {
		fingerprint_out[0] = '\0';
	}

	NetherNetResult result = NN_SUCCESS;
	uint64_t deadline = nn_now_ms() + (uint64_t)(cfg->timeout_ms > 0 ? cfg->timeout_ms : 15000);
	EVP_PKEY *client_key = NULL;
	NetherNetConnection *conn = NULL;
	char *offer = NULL, *signed_offer = NULL, *identity = NULL, *answer = NULL, *stripped = NULL;
	NnSignaling *signaling = NULL;
	ServerSignals signals = {0};

	if (cfg->game_server_token) {
		client_key = nn_load_private_key_pem(cfg->client_key_pem);
		if (!client_key) {
			return NN_CLIENT_KEY_FAIL;
		}
	}

	conn = (NetherNetConnection *)calloc(1, sizeof(NetherNetConnection));
	if (!conn) {
		EVP_PKEY_free(client_key);
		return NN_SEND_FAIL;
	}
	conn->nn = nn;
	conn->outgoing = true;
	if (cfg->network_id && valid_network_id(nn_str_c(cfg->network_id))) {
		snprintf(conn->network_id, sizeof(conn->network_id), "%s", cfg->network_id);
	} else {
		uint64_t r = 0;
		RAND_bytes((unsigned char *)&r, sizeof(r));
		snprintf(conn->network_id, sizeof(conn->network_id), "%llu", (unsigned long long)r);
	}
	conn->pc = NETHERNET_INVALID_RTC_VAR;
	atomic_store(&conn->reliable_dc, NETHERNET_INVALID_RTC_VAR);
	atomic_store(&conn->unreliable_dc, NETHERNET_INVALID_RTC_VAR);
	conn->created_ms = nn_now_ms();
	conn->reasm_expect = -1;
	nn_mutex_init(&conn->reasm_mtx);

	rtcConfiguration config = {0};
	config.enableIceTcp = false;
	config.maxMessageSize = NN_MAX_MESSAGE_SIZE;
	config.iceServers = NULL;
	config.disableAutoNegotiation = true;
	config.mtu = nn->mtu > 0 ? nn->mtu : 0;
	conn->pc = rtcCreatePeerConnection(&config);
	if (conn->pc < 0) {
		free_connection(conn);
		EVP_PKEY_free(client_key);
		return NN_WEBRTC_FAIL;
	}
	rtcSetUserPointer(conn->pc, conn);
	rtcSetStateChangeCallback(conn->pc, on_rtc_state_change);
	rtcSetIceStateChangeCallback(conn->pc, on_rtc_ice_state_change);
	rtcSetGatheringStateChangeCallback(conn->pc, on_rtc_gathering_change);

	rtcDataChannelInit reliable = {0};
	rtcDataChannelInit unreliable = {0};
	unreliable.reliability.unordered = true;
	unreliable.reliability.unreliable = true;
	unreliable.reliability.maxRetransmits = 0;
	int rdc = rtcCreateDataChannelEx(conn->pc, NN_RELIABLE_CHANNEL_LABEL, &reliable);
	int udc = rtcCreateDataChannelEx(conn->pc, NN_UNRELIABLE_CHANNEL_LABEL, &unreliable);
	if (rdc < 0 || udc < 0) {
		if (rdc >= 0) {
			rtcDeleteDataChannel(rdc);
		}
		if (udc >= 0) {
			rtcDeleteDataChannel(udc);
		}
		free_connection(conn);
		EVP_PKEY_free(client_key);
		return NN_WEBRTC_FAIL;
	}
	atomic_store(&conn->reliable_dc, rdc);
	atomic_store(&conn->unreliable_dc, udc);
	int dcs[2] = { rdc, udc };
	for (int i = 0; i < 2; ++i) {
		rtcSetUserPointer(dcs[i], conn);
		rtcSetOpenCallback(dcs[i], on_dc_open);
		rtcSetClosedCallback(dcs[i], on_dc_closed);
		rtcSetMessageCallback(dcs[i], on_dc_message);
	}

	atomic_store(&conn->pinned, true);
	nn_mutex_lock(&nn->_conns_mtx);
	conn->id = ++nn->_next_connection_id;
	link_connection(nn, conn);
	nn_mutex_unlock(&nn->_conns_mtx);

	if (rtcSetLocalDescription(conn->pc, "offer") < 0) {
		result = NN_WEBRTC_FAIL;
		goto fail;
	}
	while (!atomic_load(&conn->gathered)) {
		if (atomic_load(&conn->closed)) {
			result = NN_WEBRTC_FAIL;
			goto fail;
		}
		if (!remaining_ms(deadline)) {
			result = NN_TIMEOUT;
			goto fail;
		}
		nn_thread_sleep_ms(5);
	}

	int size = rtcGetLocalDescription(conn->pc, NULL, 0);
	if (size <= 0 || !(offer = (char *)malloc((size_t)size)) || rtcGetLocalDescription(conn->pc, offer, size) < 0) {
		result = NN_WEBRTC_FAIL;
		goto fail;
	}

	if (client_key) {
		char json_fingerprint[2048];
		size_t n = 0;
		if (build_fingerprints_json(nn_str_c(offer), json_fingerprint, sizeof(json_fingerprint), &n)) {
			result = NN_WEBRTC_FAIL;
			goto fail;
		}
		identity = nn_build_identity_envelope(client_key, json_fingerprint, n, cfg->game_server_token, cfg->idp_domain ? cfg->idp_domain : NN_MINECRAFT_ISSUER);
		if (!identity || !(signed_offer = insert_identity(offer, identity))) {
			result = NN_CLIENT_KEY_FAIL;
			goto fail;
		}
	}

	const char *body = signed_offer ? signed_offer : offer;
	size_t answer_len = 0;
	if (cfg->signaling) {
		NetherNetSignalingConfig signaling_config = *cfg->signaling;
		signaling_config.network_id = conn->network_id;
		RAND_bytes((unsigned char *)&signals.signal_id, sizeof(signals.signal_id));
		nn_mutex_init(&signals.mtx);
		ensure_ca_store(nn);
		signaling = nn_signaling_open(&signaling_config, (X509_STORE *)nn->_ca_store, on_server_signal, &signals);
		if (!signaling) {
			nn_mutex_destroy(&signals.mtx);
			result = NN_SIGNALING_FAIL;
			goto fail;
		}
		result = exchange_signals(signaling, cfg->server_network_id, &signals, body, deadline, &answer);
		if (result != NN_SUCCESS) {
			goto fail;
		}
		answer_len = strlen(answer);
		goto answered;
	}

	char url[512];
	if ((size_t)snprintf(url, sizeof(url), "%s/v1/join/%s", cfg->server_url, conn->network_id) >= sizeof(url)) {
		result = NN_INVALID_ARGS;
		goto fail;
	}
	int status = 0;
	if (!remaining_ms(deadline)) {
		result = NN_TIMEOUT;
		goto fail;
	}
	answer = http_request(nn, "POST", url, "application/sdp", body, strlen(body), &status, &answer_len, remaining_ms(deadline));
	if (!answer) {
		result = remaining_ms(deadline) ? NN_HTTP_FAIL : NN_TIMEOUT;
		goto fail;
	}
	if (status != NN_STATUS_OK) {
		nn_trace("server refused the offer (%d): %s", status, answer);
		result = NN_SERVER_REJECTED;
		goto fail;
	}

answered:;
	size_t cursor = 0;
	nn_str server_identity;
	bool pinned = cfg->expected_fingerprint && *cfg->expected_fingerprint;
	bool identity_verified = false;
	if (next_attribute(nn_str_n(answer, answer_len), "a=identity:", &cursor, &server_identity)) {
		char json_fingerprint[2048];
		size_t n = 0;
		char fingerprint[96];
		if (build_fingerprints_json(nn_str_n(answer, answer_len), json_fingerprint, sizeof(json_fingerprint), &n)) {
			result = NN_SERVER_IDENTITY_INVALID;
			goto fail;
		}
		NnIdentityError vr = nn_verify_server_identity(server_identity.buf, server_identity.len, json_fingerprint, n, fingerprint, sizeof(fingerprint));
		if (vr) {
			nn_trace("invalid server identity (%d)", vr);
			result = NN_SERVER_IDENTITY_INVALID;
			goto fail;
		}
		if (pinned && !fingerprints_equal(fingerprint, cfg->expected_fingerprint)) {
			result = NN_SERVER_IDENTITY_MISMATCH;
			goto fail;
		}
		if (fingerprint_out && fingerprint_size) {
			snprintf(fingerprint_out, fingerprint_size, "%s", fingerprint);
		}
		identity_verified = true;
	} else if (!cfg->allow_missing_identity || pinned) {
		result = NN_SERVER_IDENTITY_INVALID;
		goto fail;
	}

	stripped = strip_identity(nn_str_n(answer, answer_len));
	if (!stripped
		|| rtcSetRemoteDescription(conn->pc, stripped, "answer") < 0
		|| (identity_verified && !remote_fingerprints_signed(conn->pc, nn_str_n(answer, answer_len)))
	) {
		result = NN_WEBRTC_FAIL;
		goto fail;
	}

	while (!atomic_load(&conn->connected)) {
		if (signaling) {
			add_server_candidates(conn, &signals);
		}
		if (atomic_load(&conn->closed)) {
			result = NN_WEBRTC_FAIL;
			goto fail;
		}
		if (!remaining_ms(deadline)) {
			result = NN_TIMEOUT;
			goto fail;
		}
		nn_thread_sleep_ms(5);
	}

	char address[64];
	if (rtcGetRemoteAddress(conn->pc, address, sizeof(address)) > 0 && address[0]) {
		nn_mutex_lock(&nn->_events_mtx);
		snprintf(conn->remote_address, sizeof(conn->remote_address), "%s", address);
		for (NetherNetEvent *ev = nn->_events_head; ev; ev = ev->_next) {
			if (ev->connection_id == conn->id && !ev->remote_address[0]) {
				snprintf(ev->remote_address, sizeof(ev->remote_address), "%s", address);
			}
		}
		nn_mutex_unlock(&nn->_events_mtx);
	}

	*connection_id = conn->id;
	goto done;

fail:
	close_connection(conn);

done:
	if (signaling) {
		nn_signaling_close(signaling);
		for (int i = 0; i < signals.candidate_count; ++i) {
			free(signals.candidates[i]);
		}
		free(signals.answer);
		nn_mutex_destroy(&signals.mtx);
	}
	EVP_PKEY_free(client_key);
	free(offer);
	free(signed_offer);
	free(identity);
	free(answer);
	free(stripped);
	atomic_store(&conn->pinned, false);
	return result;
}
