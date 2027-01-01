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

#include "test_util.h"
#include "signal_client.h"
#include "nethernet/nn_peer.h"
#include "nethernet/nn_crypto.h"
#include <openssl/core_names.h>
#include <time.h>

#define ISSUER "http://127.0.0.1:19171/"
#define AUDIENCE "api://auth-minecraft-services/multiplayer"
#define CERT "signaling_test.pem"
#define KEY "signaling_test.key"
#define OPERATOR "signaling_test_operator.pem"
#define XID "2535400000000001"

static X509_STORE *store;
static EVP_PKEY *issuer_key, *player_key, *other_key;
static char *player_pem;

static void issuer_request(NnHttpConn *c, const NnHttpRequest *r, void *arg)
{
	(void)arg;
	if (nn_str_eq(r->path, "/.well-known/openid-configuration")) {
		nn_http_reply(c, NN_STATUS_OK, "application/json", "{\"issuer\":\"" ISSUER "\",\"jwks_uri\":\"https:\\/\\/127.0.0.1:19172/jwks\"}", false);
	} else if (nn_str_eq(r->path, "/jwks")) {
		BIGNUM *n = NULL, *e = NULL;
		unsigned char nb[256], eb[8];
		char n64[400], e64[16], body[1024];
		EVP_PKEY_get_bn_param(issuer_key, OSSL_PKEY_PARAM_RSA_N, &n);
		EVP_PKEY_get_bn_param(issuer_key, OSSL_PKEY_PARAM_RSA_E, &e);
		nn_base64url_encode(nb, (size_t)BN_bn2bin(n, nb), n64, sizeof(n64));
		nn_base64url_encode(eb, (size_t)BN_bn2bin(e, eb), e64, sizeof(e64));
		BN_free(n);
		BN_free(e);
		snprintf(body, sizeof(body), "{\"keys\": [ {\"kty\":\"RSA\", \"x5c\":[\"a\",\"b\"], \"kid\":\"test-key\",\"n\":\"%s\",\"e\":\"%s\"} ]}", n64, e64);
		nn_http_reply(c, NN_STATUS_OK, "application/json", body, false);
	} else {
		nn_http_reply(c, NN_STATUS_NOT_FOUND, "text/plain", "", false);
	}
}

typedef struct
{
	const char *alg, *kid, *iss, *aud, *xid, *xname;
	int expires_in;
	EVP_PKEY *cpk;
	size_t filler;
} Token;

static const Token valid = { "RS256", "test-key", ISSUER, AUDIENCE, "\"xid\":\"" XID "\",", "Steve", 3600, NULL, 0 };

static char *make_token(const Token *t)
{
	static char payload[8000], text[12000];
	char header[128], cpk[256], header64[200], sig64[400];
	unsigned char *der = NULL, sig[256];
	size_t sig_len = sizeof(sig);
	int der_len = i2d_PUBKEY(t->cpk ? t->cpk : player_key, &der);
	nn_base64_encode(der, (size_t)der_len, cpk, sizeof(cpk));
	OPENSSL_free(der);
	snprintf(header, sizeof(header), "{\"alg\":\"%s\",\"kid\":\"%s\",\"typ\":\"JWT\"}", t->alg, t->kid);
	int n = snprintf(payload, sizeof(payload), "{\"iss\":\"%s\",\"aud\":\"%s\",\"exp\":%lld,%s\"xname\":\"%s\",\"cpk\":\"%s\",\"filler\":\"", t->iss, t->aud, (long long)time(NULL) + t->expires_in, t->xid, t->xname, cpk);
	memset(payload + n, 'x', t->filler);
	snprintf(payload + n + t->filler, sizeof(payload) - (size_t)n - t->filler, "\"}");
	nn_base64url_encode(header, strlen(header), header64, sizeof(header64));
	size_t len = (size_t)snprintf(text, sizeof(text), "%s.", header64);
	len += nn_base64url_encode(payload, strlen(payload), text + len, sizeof(text) - len);
	EVP_MD_CTX *md = EVP_MD_CTX_new();
	if (EVP_DigestSignInit(md, NULL, EVP_sha256(), NULL, issuer_key) != 1 || EVP_DigestSign(md, sig, &sig_len, (unsigned char *)text, len) != 1) {
		sig_len = 1;
	}
	EVP_MD_CTX_free(md);
	nn_base64url_encode(sig, sig_len, sig64, sizeof(sig64));
	char *out = (char *)malloc(len + strlen(sig64) + 2);
	snprintf(out, len + strlen(sig64) + 2, "%s.%s", text, sig64);
	return out;
}

static NetherNet *new_peer(void)
{
	NetherNet *nn = (NetherNet *)calloc(1, sizeof(NetherNet));
	nn->operator_key_path = OPERATOR;
	nn->operator_domain = "signaling.test";
	nn->allow_unauthenticated = true;
	nn_peer_init(nn);
	X509_STORE_up_ref(store);
	nn->_ca_store = store;
	return nn;
}

static NetherNet *new_server(const char *urls)
{
	NetherNet *nn = new_peer();
	NetherNetResult r = nn_startup(nn, urls);
	if (!check(r == NN_SUCCESS, "server start")) {
		printf("     %s gave %d\n", urls, r);
	}
	nn_set_server_information(nn, "{\"name\":\"Signaling\"}");
	return nn;
}

static void end(NetherNet *nn)
{
	nn_destroy(nn);
	free(nn);
}

static bool wait_for(NetherNet *nn, NetherNetEvent *ev, NetherNetEventType type, int timeout_ms)
{
	for (uint64_t until = nn_now_ms() + (uint64_t)timeout_ms; nn_now_ms() < until;) {
		nn_update_cycle(nn);
		while (nn_poll_event(nn, ev)) {
			if (ev->type == type) {
				return true;
			}
			nn_free_event(ev);
		}
		nn_thread_sleep_ms(2);
	}
	return false;
}

static NetherNetResult join(NetherNet *client, const char *url, const char *token, uint64_t *id)
{
	NetherNetClientConfig cfg = {0};
	cfg.server_url = url;
	cfg.game_server_token = token;
	cfg.client_key_pem = player_pem;
	cfg.timeout_ms = 10000;
	return nn_client_connect(client, &cfg, id, NULL, 0);
}

static bool answers(NetherNet *client, const char *url)
{
	char *info = nn_query(client, url);
	bool ok = info && strstr(info, "Signaling");
	free(info);
	return ok;
}

static void expect_status(const char *name, const char *method, const char *url, const char *body, int expect)
{
	int status;
	char *r = call(method, url, body, store, 5000, &status);
	if (!check(r && status == expect, name)) {
		printf("     expected %d, got %d: %s\n", expect, status, r ? r : "NULL");
	}
	free(r);
}

static void test_logins(NetherNet *client)
{
	NetherNet *server = new_server("http://127.0.0.1:19173");
	NetherNetEvent ev = {0};
	uint64_t id;
	server->allow_unauthenticated = false;

	Token t = valid;
	t.xname = "Te\\u015ft\\ud83d\\ude00";
	t.filler = 5000;
	char *token = make_token(&t);
	check(join(client, "http://127.0.0.1:19173", token, &id) == NN_SUCCESS, "valid token");
	if (check(wait_for(server, &ev, NN_EVENT_CONNECTED, 5000), "valid token event")) {
		check(!strcmp(ev.identity.xid, XID) && !strcmp(ev.identity.xname, "Te\xc5\x9ft\xf0\x9f\x98\x80"), "identity");
		nn_free_event(&ev);
	}
	free(token);

	Token bad[10];
	const char *names[10] = { "alg none", "alg ES384", "unknown kid", "wrong issuer", "wrong audience", "no xid", "xid is a number", "expired", "key of another player", "name too long" };
	for (int i = 0; i < 10; ++i) {
		bad[i] = valid;
	}
	bad[0].alg = "none";
	bad[1].alg = "ES384";
	bad[2].kid = "other-key";
	bad[3].iss = "http://127.0.0.1:19171/other/";
	bad[4].aud = "api://something-else";
	bad[5].xid = "";
	bad[6].xid = "\"xid\":2535400000000001,";
	bad[7].expires_in = -120;
	bad[8].cpk = other_key;
	bad[9].xname = "0123456789012345678901234567890123456789012345678901234567890123";
	for (int i = 0; i < 10; ++i) {
		token = make_token(bad + i);
		check(join(client, "http://127.0.0.1:19173", token, &id) == NN_SERVER_REJECTED, names[i]);
		free(token);
	}
	check(join(client, "http://127.0.0.1:19173", NULL, &id) == NN_SERVER_REJECTED, "no token");
	end(server);

	server = new_server("http://127.0.0.1:19173");
	token = make_token(&valid);
	char *sig = strrchr(token, '.') + 10, *payload = strchr(token, '.') + 30, old = *sig;
	*sig = old == 'A' ? 'B' : 'A';
	check(join(client, "http://127.0.0.1:19173", token, &id) == NN_SERVER_REJECTED, "changed signature");
	*sig = old;
	old = *payload;
	*payload = old == 'A' ? 'B' : 'A';
	check(join(client, "http://127.0.0.1:19173", token, &id) == NN_SERVER_REJECTED, "changed payload");
	*payload = old;
	check(join(client, "http://127.0.0.1:19173", token, &id) == NN_SUCCESS, "the same token unchanged");
	check(join(client, "http://127.0.0.1:19173", NULL, &id) == NN_SUCCESS, "no token when it is allowed");
	free(token);

	static char sdp[20000];
	const char *fingerprint = "a=fingerprint:sha-256 AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99";
	Token expired = valid;
	expired.expires_in = -120;
	token = make_token(&expired);
	const char *fingerprints = "{}";
	char *identity = nn_build_identity_envelope(player_key, fingerprints, 2, token, ISSUER);
	snprintf(sdp, sizeof(sdp), "v=0\r\n%s\r\na=identity:%s\r\n", fingerprint, identity);
	expect_status("status of an expired token", "POST", "http://127.0.0.1:19173/v1/join/123", sdp, NN_STATUS_UNAUTHORIZED);
	free(identity);
	free(token);
	token = make_token(&valid);
	identity = nn_build_identity_envelope(player_key, fingerprints, 2, token, ISSUER);
	snprintf(sdp, sizeof(sdp), "v=0\r\n%s\r\na=identity:%s\r\n", fingerprint, identity);
	expect_status("status of other fingerprints", "POST", "http://127.0.0.1:19173/v1/join/123", sdp, NN_STATUS_FORBIDDEN);
	free(identity);
	free(token);
	expect_status("status of a broken identity", "POST", "http://127.0.0.1:19173/v1/join/123", "v=0\r\na=identity:!!!\r\n", NN_STATUS_BAD_REQUEST);
	end(server);

	server = new_server("http://127.0.0.1:19173");
	expect_status("info", "GET", "http://127.0.0.1:19173/v1/join", NULL, NN_STATUS_OK);
	expect_status("info with a query", "GET", "http://127.0.0.1:19173/v1/join?x=1", NULL, NN_STATUS_OK);
	expect_status("other path", "GET", "http://127.0.0.1:19173/v1/joinx", NULL, NN_STATUS_NOT_FOUND);
	expect_status("info with a slash", "GET", "http://127.0.0.1:19173/v1/join/", NULL, NN_STATUS_NOT_FOUND);
	expect_status("offer without an id", "POST", "http://127.0.0.1:19173/v1/join/", "v=0\r\n", NN_STATUS_NOT_FOUND);
	expect_status("bad id", "POST", "http://127.0.0.1:19173/v1/join/a%20b/c", "v=0\r\n", NN_STATUS_BAD_REQUEST);
	expect_status("no sdp", "POST", "http://127.0.0.1:19173/v1/join/123", "hello", NN_STATUS_BAD_REQUEST);
	expect_status("other method", "PUT", "http://127.0.0.1:19173/v1/join", "x", NN_STATUS_NOT_FOUND);
	end(server);
}

static void test_https(NetherNet *client)
{
	NetherNet *server = new_peer(), *stranger = new_peer();
	NetherNetEvent ev = {0};
	uint64_t id;
	check(nn_startup(server, "https://127.0.0.1:19174") == NN_INVALID_ARGS, "https without a certificate");
	server->tls_cert_path = CERT;
	server->tls_key_path = KEY;
	check(nn_startup(server, "http://127.0.0.1:19174") == NN_INVALID_ARGS, "certificate without https");
	check(nn_startup(server, "https://127.0.0.1:19174") == NN_SUCCESS, "https start");
	nn_set_server_information(server, "{\"name\":\"Signaling\"}");
	check(answers(client, "https://127.0.0.1:19174"), "https query");
	check(join(client, "https://127.0.0.1:19174", NULL, &id) == NN_SUCCESS && wait_for(server, &ev, NN_EVENT_CONNECTED, 5000), "https join");
	X509_STORE_free((X509_STORE *)stranger->_ca_store);
	stranger->_ca_store = X509_STORE_new();
	check(!answers(stranger, "https://127.0.0.1:19174"), "https with an unknown certificate");
	end(stranger);
	end(server);
}

static bool has_ip6(void)
{
	NnHttpServer s = {0};
	nn_addr a = {0};
	a.is_ip6 = true;
	a.ip[15] = 1;
	a.port = 19179;
	nn_http_server_init(&s);
	bool ok = nn_http_server_listen(&s, &a, false) == NN_HTTP_LISTEN_OK;
	nn_http_server_free(&s);
	return ok;
}

static void test_listening(NetherNet *client)
{
	bool ip6 = has_ip6();
	if (!ip6) {
		puts("this system has no ipv6, skipping that part");
	}
	NetherNet *server = new_server("http://[::]:19175");
	check(answers(client, "http://127.0.0.1:19175"), "[::] on ipv4");
	check(!ip6 || answers(client, "http://[::1]:19175"), "[::] on ipv6");
	end(server);

	server = new_server(" http://127.0.0.1:19176, localhost:19177 ,:19178");
	check(answers(client, "http://127.0.0.1:19176") && answers(client, "http://127.0.0.1:19177") && answers(client, "http://localhost:19178"), "three addresses");

	NetherNet *second = new_peer();
	check(nn_startup(second, "http://127.0.0.1:19175,127.0.0.1:19176") == NN_LISTEN_FAIL, "port in use");
	check(!answers(client, "http://127.0.0.1:19175"), "nothing listens after a failed start");
	static const char *const bad[] = { "", ",", "ftp://127.0.0.1:19175", "http://127.0.0.1:0", "http://127.0.0.1:65536", "http://some.host:19175", "http://127.0.0.1:19175/x", "127.0.0.1", "http://[::1:19175" };
	for (size_t i = 0; i < sizeof(bad) / sizeof(*bad); ++i) {
		NetherNetResult r = nn_startup(second, bad[i]);
		bool ok = i == 7 ? r == NN_SUCCESS || r == NN_LISTEN_FAIL : r == NN_INVALID_ARGS;
		if (!check(ok, "bad address")) {
			printf("     \"%s\" gave %d\n", bad[i], r);
		}
		if (r == NN_SUCCESS) {
			end(second);
			second = new_peer();
		}
	}
	check(nn_startup(second, "http://127.0.0.1:19175") == NN_SUCCESS, "start after failed ones");
	end(second);
	end(server);
}

static void test_message_limit(NetherNet *client)
{
	static const struct { int limit, send; bool kicked; } cases[] = { { 50, 1000, true }, { 0, 3000, false }, { -1, 6000, false }, { 0, 6000, true } };
	NetherNetEvent ev = {0};
	uint64_t id;
	for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
		NetherNet *server = new_peer();
		server->max_messages_per_sec = cases[i].limit;
		check(nn_startup(server, "http://127.0.0.1:19173") == NN_SUCCESS, "server start");
		if (!check(join(client, "http://127.0.0.1:19173", NULL, &id) == NN_SUCCESS && wait_for(server, &ev, NN_EVENT_CONNECTED, 5000), "join")) {
			end(server);
			continue;
		}
		for (int k = 0; k < cases[i].send; ++k) {
			nn_send(client, id, "hello", 5, NN_CHANNEL_RELIABLE);
		}
		int got = 0;
		bool kicked = false;
		for (uint64_t until = nn_now_ms() + 8000; nn_now_ms() < until && got < cases[i].send && !kicked;) {
			nn_update_cycle(server);
			while (nn_poll_event(server, &ev)) {
				got += ev.type == NN_EVENT_DATA;
				kicked = kicked || ev.type == NN_EVENT_DISCONNECTED;
				nn_free_event(&ev);
			}
			nn_thread_sleep_ms(1);
		}
		printf("limit %d: %d of %d messages arrived%s\n", cases[i].limit, got, cases[i].send, kicked ? ", then kicked" : "");
		check(kicked == cases[i].kicked && (kicked || got == cases[i].send), "message limit");
		end(server);
	}
}

static void keep_offer(void *arg, const char *text)
{
	NnSignal signal;
	char **offer = (char **)arg;
	if (!*offer && nn_signal_parse(nn_str_c(text), &signal) && signal.type == NN_SIGNAL_OFFER) {
		*offer = (char *)calloc(1, signal.data.len + 1);
		memcpy(*offer, signal.data.buf, signal.data.len);
	}
}

static bool nothing_counted(NetherNet *server)
{
	nn_mutex_lock(&server->_limits_mtx);
	bool empty = !server->_pending;
	for (size_t i = 0; i < NN_IP_BUCKETS; ++i) {
		empty = empty && !server->_ip_buckets[i];
	}
	nn_mutex_unlock(&server->_limits_mtx);
	return empty;
}

static bool wait_nothing_counted(NetherNet *server, int timeout_ms)
{
	for (uint64_t until = nn_now_ms() + (uint64_t)timeout_ms; nn_now_ms() < until && !nothing_counted(server);) {
		nn_update_cycle(server);
		nn_thread_sleep_ms(5);
	}
	return nothing_counted(server);
}

static NN_THREAD_RETURN churn(void *arg)
{
	NetherNet *client = (NetherNet *)arg;
	uint64_t id;
	for (int i = 0; i < 4; ++i) {
		if (join(client, "http://127.0.0.1:19174", NULL, &id) == NN_SUCCESS) {
			nn_disconnect(client, id);
		}
		nn_update_cycle(client);
	}
	return 0;
}

static void test_limits(NetherNet *client)
{
	NetherNet *server = new_peer();
	NetherNetEvent ev = {0};
	uint64_t id[4];
	server->max_pending_per_ip = 2;
	server->max_connections_per_ip = 3;
	check(nn_startup(server, "http://127.0.0.1:19173") == NN_SUCCESS, "server start");
	for (int i = 0; i < 3; ++i) {
		check(join(client, "http://127.0.0.1:19173", NULL, &id[i]) == NN_SUCCESS && wait_for(server, &ev, NN_EVENT_CONNECTED, 5000), "connected players are not pending");
	}
	check(join(client, "http://127.0.0.1:19173", NULL, &id[3]) == NN_SERVER_REJECTED, "connections per ip");
	nn_disconnect(client, id[0]);
	nn_update_cycle(client);
	check(wait_for(server, &ev, NN_EVENT_DISCONNECTED, 5000), "a player leaves");
	check(join(client, "http://127.0.0.1:19173", NULL, &id[0]) == NN_SUCCESS && wait_for(server, &ev, NN_EVENT_CONNECTED, 5000), "the place is free again");
	for (uint64_t i = 1; i <= server->_next_connection_id; ++i) {
		nn_disconnect(server, i);
	}
	check(wait_nothing_counted(server, 5000), "kicked players are not counted");

	char *offer = NULL;
	SignalClient c = {0};
	c.send = keep_offer;
	c.arg = &offer;
	c.id = 1;
	if (check(signal_client_offer(&c) && offer, "offer")) {
		server->max_connections_per_ip = 10;
		expect_status("first pending", "POST", "http://127.0.0.1:19173/v1/join/1", offer, NN_STATUS_OK);
		expect_status("second pending", "POST", "http://127.0.0.1:19173/v1/join/2", offer, NN_STATUS_OK);
		expect_status("pending per ip", "POST", "http://127.0.0.1:19173/v1/join/3", offer, NN_STATUS_TOO_MANY_REQUESTS);
		server->max_pending_per_ip = 10;
		server->max_pending = 2;
		expect_status("pending in total", "POST", "http://127.0.0.1:19173/v1/join/3", offer, NN_STATUS_TOO_MANY_REQUESTS);
		check(wait_nothing_counted(server, NN_HANDSHAKE_TIMEOUT_SEC * 1000 + 5000), "pending players time out");
		expect_status("pending after the timeout", "POST", "http://127.0.0.1:19173/v1/join/4", offer, NN_STATUS_OK);
	}
	signal_client_close(&c);
	free(offer);
	end(server);

	server = new_server("http://127.0.0.1:19174");
	NetherNet *clients[4];
	nn_thread_t threads[4];
	for (int i = 0; i < 4; ++i) {
		clients[i] = new_peer();
		nn_thread_create(&threads[i], churn, clients[i]);
	}
	int joined = 0;
	for (uint64_t until = nn_now_ms() + 15000; nn_now_ms() < until && joined < 16;) {
		if (wait_for(server, &ev, NN_EVENT_CONNECTED, 100)) {
			++joined;
		}
	}
	for (int i = 0; i < 4; ++i) {
		nn_thread_join(threads[i]);
		end(clients[i]);
	}
	check(joined == 16, "players join at the same time");
	check(wait_nothing_counted(server, 10000), "nobody is counted after everyone left");
	end(server);
}

static void test_shutdown(void)
{
	NetherNet *server = new_server("http://127.0.0.1:19173"), *client = new_peer();
	NetherNetEvent ev = {0};
	uint64_t id;
	check(join(client, "http://127.0.0.1:19173", NULL, &id) == NN_SUCCESS && wait_for(server, &ev, NN_EVENT_CONNECTED, 5000), "join");
	nn_send(server, ev.connection_id, "server closed", 13, NN_CHANNEL_RELIABLE);
	uint64_t start = nn_now_ms();
	end(server);
	uint64_t took = nn_now_ms() - start;
	printf("shutdown took %llu ms\n", (unsigned long long)took);
	check(took < 4000, "shutdown time");
	if (check(wait_for(client, &ev, NN_EVENT_DATA, 5000), "last message before a shutdown")) {
		check(ev.len == 13 && !memcmp(ev.data, "server closed", 13), "last message");
		nn_free_event(&ev);
	}
	check(wait_for(client, &ev, NN_EVENT_DISCONNECTED, 5000), "client notices the shutdown");
	end(client);
}

int main(void)
{
	static TestServer issuer;
	BUF_MEM *mem = NULL;
	setvbuf(stdout, NULL, _IONBF, 0);
	store = X509_STORE_new();
	issuer_key = EVP_RSA_gen(2048);
	player_key = EVP_EC_gen("P-384");
	other_key = EVP_EC_gen("P-384");
	BIO *b = BIO_new(BIO_s_mem());
	PEM_write_bio_PrivateKey(b, player_key, NULL, NULL, 0, NULL, NULL);
	BIO_get_mem_ptr(b, &mem);
	player_pem = (char *)calloc(1, mem->length + 1);
	memcpy(player_pem, mem->data, mem->length);
	BIO_free(b);

	if (check(make_cert(CERT, KEY, "DNS:localhost,IP:127.0.0.1,IP:::1", false, store), "certificate")
		&& check(test_server_start(&issuer, issuer_request, NULL, 19171, 19172, CERT, KEY), "issuer start")
	) {
		NetherNet *client = new_peer();
		check(nn_trust_issuer(client, ISSUER), "trust the issuer");
		check(nn_refresh_issuer(client, ISSUER), "refresh the keys");
		test_logins(client);
		test_https(client);
		test_listening(client);
		test_message_limit(client);
		test_limits(client);
		test_shutdown();
		end(client);
		test_server_stop(&issuer);
	}

	X509_STORE_free(store);
	EVP_PKEY_free(issuer_key);
	EVP_PKEY_free(player_key);
	EVP_PKEY_free(other_key);
	free(player_pem);
	remove(CERT);
	remove(KEY);
	remove(OPERATOR);
	return finish();
}
