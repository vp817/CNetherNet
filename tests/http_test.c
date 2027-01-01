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
#if defined(_WIN32) || defined(__WIN32__) || defined(_WIN64)
#include <ws2tcpip.h>
#define close_socket closesocket
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#define close_socket close
#endif
#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

#define BAD ((nn_socket_t)-1)
#define PLAIN "http://127.0.0.1:19181"
#define TLS "https://127.0.0.1:19182"

#define POST "POST /echo HTTP/1.1\r\n"
#define CHUNKED POST "Transfer-Encoding: chunked\r\n\r\n"

static unsigned rng = 0x71c0ffeeu;
static unsigned long later_id = 0;
static uint64_t later_at = 0;

static const char *const raw_answers[] = {
	"HTTP/1.1 200 OK\r\n\r\nuntil the end",
	"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
	"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n",
	"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc",
	"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc",
	"HTTP/1.1 204 No Content\r\n\r\n",
	"garbage\r\n\r\n",
	"HTTP/1.1 200 OK\r\nabc\r\n\r\n",
	"HTTP/1.1 2x0 OK\r\n\r\n",
	"HTTP/1.1 200 OK\r\nContent-Length: 999999\r\n\r\n",
	"",
	NULL
};
static const char *const raw_bodies[] = { "until the end", "abc", NULL, NULL, "abc", "", NULL, NULL, NULL, NULL, NULL };
static nn_socket_t raw_listener;

typedef struct
{
	const char *name;
	const char *request;
	int status;
	const char *body;
	bool closes;
} Case;

static unsigned rnd()
{
	rng ^= rng << 13;
	rng ^= rng >> 17;
	rng ^= rng << 5;
	return rng;
}

static void test_b64()
{
	static const char *plain[] = { "", "f", "fo", "foo", "foob", "fooba", "foobar" };
	static const char *b64[] = { "", "Zg==", "Zm8=", "Zm9v", "Zm9vYg==", "Zm9vYmE=", "Zm9vYmFy" };
	static const char *url[] = { "", "Zg", "Zm8", "Zm9v", "Zm9vYg", "Zm9vYmE", "Zm9vYmFy" };
	char enc[512], out[512];
	for (size_t i = 0; i < sizeof(plain) / sizeof(*plain); ++i) {
		check(nn_base64_encode(plain[i], strlen(plain[i]), enc, sizeof(enc)) == strlen(b64[i]) && !strcmp(enc, b64[i]), "base64 RFC 4648 encode");
		check(nn_base64_decode(b64[i], strlen(b64[i]), out, sizeof(out)) == strlen(plain[i]) && !memcmp(out, plain[i], strlen(plain[i])), "base64 RFC 4648 decode");
		check(nn_base64url_encode(plain[i], strlen(plain[i]), enc, sizeof(enc)) == strlen(url[i]) && !strcmp(enc, url[i]), "base64url RFC 4648 encode");
		check(nn_base64url_decode(url[i], strlen(url[i]), out, sizeof(out)) == strlen(plain[i]) && !memcmp(out, plain[i], strlen(plain[i])), "base64url RFC 4648 decode");
	}
	for (int k = 0; k < 2000; ++k) {
		unsigned char in[300];
		size_t n = rnd() % 300 + 1;
		for (size_t i = 0; i < n; ++i) {
			in[i] = (unsigned char)rnd();
		}
		for (int u = 0; u < 2; ++u) {
			size_t m = u ? nn_base64url_encode(in, n, enc, sizeof(enc)) : nn_base64_encode(in, n, enc, sizeof(enc));
			size_t q = u ? nn_base64url_decode(enc, m, out, sizeof(out)) : nn_base64_decode(enc, m, out, sizeof(out));
			check(q == n && !memcmp(in, out, n), "base64 random round trip");
		}
	}
	check(!nn_base64_decode("Zg$=", 4, out, sizeof(out)) && !nn_base64url_decode("Zg+=", 4, out, sizeof(out)), "base64 invalid and wrong alphabet");
	check(!nn_base64_decode("a", 1, out, sizeof(out)) && !nn_base64url_decode("a", 1, out, sizeof(out)), "base64 impossible length");
	for (int u = 0; u < 2; ++u) {
		unsigned char guarded[12]; memset(guarded, 0xa5, sizeof(guarded));
		check(!(u ? nn_base64_encode("foo", 3, (char *)guarded, 4) : nn_base64url_encode("foo", 3, (char *)guarded, 4)) && guarded[4] == 0xa5, "base64 short output has no overflow");
	}
}

static void test_json_addr_url()
{
	nn_str t;
	double d;
	char ip[80];
	nn_addr a;
	NnUrl u;
	const char *j = "{\"keys\":[{\"kid\":\"zero\"},{\"kid\":\"two\"}],\"s\":\"a\\n\\\"\\/\\u00e9\",\"face\":\"\\ud83d\\ude00\",\"n\":-2.5e3}";
	char *s;
	check(nn_json_find(nn_str_c(j), "$.keys[1].kid", &t) && nn_str_eq(t, "\"two\""), "json nested path");
	check(!nn_json_find(nn_str_c(j), "$.keys[2].kid", &t) && !nn_json_find(nn_str_c(j), "$.nope", &t), "json missing key");
	s = nn_json_str(nn_str_c(j), "$.s"); check(s && !strcmp(s, "a\n\"/\xc3\xa9"), "json escapes"); free(s);
	s = nn_json_str(nn_str_c(j), "$.face"); check(s && !strcmp(s, "\xf0\x9f\x98\x80"), "json surrogate pair"); free(s);
	check(!nn_json_str(nn_str_c("{\"x\":\"\\ud800\"}"), "$.x") && !nn_json_str(nn_str_c("{\"x\":\"\\u0000\"}"), "$.x"), "json rejected unicode");
	check(!nn_json_find(nn_str_c("{\"x\":\"\\q\"}"), "$.x", &t) && !nn_json_find(nn_str_c("{\"x\":\"bad"), "$.x", &t), "json bad strings");
	check(!nn_json_find(nn_str_c("{\"a\":1 \"b\":2}"), "$.b", &t) && !nn_json_find(nn_str_n("{\"a\":\"\x01\"}", 10), "$.a", &t), "json malformed syntax");
	check(nn_json_num(nn_str_c(j), "$.n", &d) && d == -2500.0 && !nn_json_num(nn_str_c("{\"x\":\"1\"}"), "$.x", &d), "json numbers");
	for (int depth = 5; depth <= 200; depth += 195) {
		char deep[430];
		int p = snprintf(deep, sizeof(deep), "{\"d\":");
		memset(deep + p, '[', (size_t)depth);
		memset(deep + p + depth, ']', (size_t)depth);
		snprintf(deep + p + depth * 2, sizeof(deep) - (size_t)(p + depth * 2), ",\"x\":1}");
		check(nn_json_find(nn_str_c(deep), "$.x", &t) == (depth == 5), "json depth limit");
	}
	for (size_t n = 0; n <= strlen(j); ++n) {
		char *p = (char *)malloc(n ? n : 1);
		if (n) {
			memcpy(p, j, n);
		}
		nn_json_find(nn_str_n(p, n), "$.keys[1].kid", &t);
		free(p);
		++checks;
	}
	check(nn_addr_parse("1.2.3.4", &a) && !a.is_ip6 && (a.port = 80, nn_addr_ip_port(&a, ip, sizeof(ip)), !strcmp(ip, "1.2.3.4:80")), "address v4");
	check(nn_addr_parse("[::1]", &a) && a.is_ip6 && (a.port = 80, nn_addr_ip_port(&a, ip, sizeof(ip)), !strcmp(ip, "[::1]:80")), "address v6");
	check(nn_addr_parse("::ffff:1.2.3.4", &a) && !a.is_ip6 && !nn_addr_parse("[::1", &a) && !nn_addr_parse("300.1.1.1", &a), "address mapped and invalid");
	check(nn_url_parse("http://a/x?q", &u) && !u.https && u.port == 80 && !strcmp(u.host, "a") && !strcmp(u.path, "/x?q"), "url http path");
	check(nn_url_parse("https://[::1]:19132/a", &u) && u.https && u.port == 19132 && !strcmp(u.host, "::1"), "url https v6");
	check(nn_url_parse("http://:80", &u) && !u.host[0], "url empty host");
	{
		const char *bad[] = { "ftp://a", "a", "http://a:0", "http://a:65536", "http://a:99999999", "http://a:b", "http://u@a", "http://a b", "http://a\n", "http://[::1" };
		for (size_t i = 0; i < sizeof(bad) / sizeof(*bad); ++i) {
			check(!nn_url_parse(bad[i], &u), "url rejects invalid");
		}
	}
}

static void on_request(NnHttpConn *c, const NnHttpRequest *r, void *arg)
{
	(void)arg;
	if (nn_str_eq(r->method, "GET") && nn_str_eq(r->path, "/hello")) {
		nn_http_reply(c, NN_STATUS_OK, "text/plain", "hi", false);
	} else if (nn_str_eq(r->method, "GET") && nn_str_eq(r->path, "/query")) {
		nn_http_reply(c, nn_str_eq(r->query, "a=1?b") ? NN_STATUS_OK : NN_STATUS_SERVER_ERROR, "text/plain", "q", false);
	} else if (nn_str_eq(r->method, "POST") && nn_str_eq(r->path, "/echo")) {
		char *body = (char *)malloc(r->body.len + 1);
		memcpy(body, r->body.buf, r->body.len);
		body[r->body.len] = '\0';
		nn_http_reply(c, NN_STATUS_OK, "text/plain", body, false);
		free(body);
	} else if (nn_str_eq(r->method, "POST") && nn_str_eq(r->path, "/later")) {
		later_id = c->id;
		later_at = nn_now_ms() + 100;
	} else {
		nn_http_reply(c, NN_STATUS_NOT_FOUND, "text/plain", "no", false);
	}
}

static void answer_later(NnHttpServer *http)
{
	if (later_id && nn_now_ms() >= later_at) {
		NnHttpConn *c = nn_http_find(http, later_id);
		if (c) {
			nn_http_reply(c, NN_STATUS_OK, "text/plain", "later", false);
		}
		later_id = 0;
	}
}

static nn_socket_t dial()
{
	struct sockaddr_in a;
	nn_socket_t fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
	memset(&a, 0, sizeof(a));
	a.sin_family = AF_INET;
	a.sin_port = htons(19181);
	a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	if (fd == BAD || connect(fd, (struct sockaddr *)&a, sizeof(a))) {
		return BAD;
	}
#if defined(_WIN32) || defined(__WIN32__) || defined(_WIN64)
	DWORD timeout = 3000, send_timeout = 200;
#else
	struct timeval timeout = { 3, 0 }, send_timeout = { 0, 200000 };
#endif
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, (const char *)&timeout, sizeof(timeout));
	setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, (const char *)&send_timeout, sizeof(send_timeout));
	return fd;
}

static void put(nn_socket_t fd, const char *data, size_t len)
{
	while (len) {
		int n = (int)send(fd, data, len > 65536 ? 65536 : (int)len, MSG_NOSIGNAL);
		if (n <= 0) {
			return;
		}
		data += n;
		len -= (size_t)n;
	}
}

static int response(nn_socket_t fd, char *body, size_t cap)
{
	char head[1024];
	size_t n = 0;
	while (n < 4 || memcmp(head + n - 4, "\r\n\r\n", 4)) {
		if (n + 1 >= sizeof(head) || recv(fd, head + n, 1, 0) != 1) {
			return 0;
		}
		++n;
	}
	head[n] = '\0';
	const char *cl = strstr(head, "Content-Length: ");
	size_t len = cl ? strtoul(cl + 16, NULL, 10) : 0;
	if (strncmp(head, "HTTP/1.1 ", 9) || len >= cap) {
		return 0;
	}
	for (n = 0; n < len;) {
		int r = (int)recv(fd, body + n, (int)(len - n), 0);
		if (r <= 0) {
			return 0;
		}
		n += (size_t)r;
	}
	body[len] = '\0';
	return atoi(head + 9);
}

static bool closed(nn_socket_t fd)
{
	char x;
	return recv(fd, &x, 1, 0) == 0;
}

static void run_case(const char *name, const char *request, size_t len, int status, const char *expect, bool closes)
{
	char body[512];
	nn_socket_t fd = dial();
	put(fd, request, len);
	int got = response(fd, body, sizeof(body));
	if (!check(got == status && (!expect || !strcmp(body, expect)), name)) {
		printf("     expected %d, got %d\n", status, got);
	}
	if (closes) {
		check(closed(fd), name);
	} else {
		put(fd, "GET /hello HTTP/1.1\r\n\r\n", 23);
		check(response(fd, body, sizeof(body)) == NN_STATUS_OK && !strcmp(body, "hi"), name);
	}
	close_socket(fd);
}

static void test_requests()
{
	static const Case cases[] = {
		{ "get", "GET /hello HTTP/1.1\r\nHost: x\r\n\r\n", NN_STATUS_OK, "hi", false },
		{ "query", "GET /query?a=1?b HTTP/1.1\r\n\r\n", NN_STATUS_OK, "q", false },
		{ "not found", "GET /nope HTTP/1.1\r\n\r\n", NN_STATUS_NOT_FOUND, "no", false },
		{ "http 1.0", "GET /hello HTTP/1.0\r\n\r\n", NN_STATUS_OK, "hi", true },
		{ "http 1.0 keep-alive", "GET /hello HTTP/1.0\r\nConnection: Keep-Alive\r\n\r\n", NN_STATUS_OK, "hi", false },
		{ "connection close", "GET /hello HTTP/1.1\r\nConnection: foo, close\r\n\r\n", NN_STATUS_OK, "hi", true },
		{ "body", POST "content-length:  3 \r\n\r\nhey", NN_STATUS_OK, "hey", false },
		{ "same length twice", POST "Content-Length: 3\r\nContent-Length: 3\r\n\r\nhey", NN_STATUS_OK, "hey", false },
		{ "empty body", POST "\r\n", NN_STATUS_OK, "", false },
		{ "empty line after a body", POST "Content-Length: 3\r\n\r\nhey\r\n", NN_STATUS_OK, "hey", false },
		{ "chunked", CHUNKED "2;x=y\r\nhe\r\n1\r\ny\r\n00A\r\n0123456789\r\n0\r\n\r\n", NN_STATUS_OK, "hey0123456789", false },
		{ "answered later", "POST /later HTTP/1.1\r\nContent-Length: 0\r\n\r\n", NN_STATUS_OK, "later", false },
		{ "length and chunked", POST "Content-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", NN_STATUS_BAD_REQUEST, NULL, true },
		{ "chunked and length", POST "Transfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n", NN_STATUS_BAD_REQUEST, NULL, true },
		{ "two lengths", POST "Content-Length: 3\r\nContent-Length: 4\r\n\r\nheyy", NN_STATUS_BAD_REQUEST, NULL, true },
		{ "length list", POST "Content-Length: 3, 3\r\n\r\nhey", NN_STATUS_BAD_REQUEST, NULL, true },
		{ "negative length", POST "Content-Length: -1\r\n\r\n", NN_STATUS_BAD_REQUEST, NULL, true },
		{ "length with a sign", POST "Content-Length: +5\r\n\r\nhello", NN_STATUS_BAD_REQUEST, NULL, true },
		{ "length with a space", POST "Content-Length: 5 5\r\n\r\nhello", NN_STATUS_BAD_REQUEST, NULL, true },
		{ "hex length", POST "Content-Length: 0x5\r\n\r\nhello", NN_STATUS_BAD_REQUEST, NULL, true },
		{ "no length value", POST "Content-Length:\r\n\r\n", NN_STATUS_BAD_REQUEST, NULL, true },
		{ "gzip", POST "Transfer-Encoding: gzip\r\n\r\n", NN_STATUS_NOT_IMPLEMENTED, NULL, true },
		{ "gzip and chunked", POST "Transfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n", NN_STATUS_NOT_IMPLEMENTED, NULL, true },
		{ "chunked twice", POST "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", NN_STATUS_NOT_IMPLEMENTED, NULL, true },
		{ "space before the colon", "GET /hello HTTP/1.1\r\nHost : x\r\n\r\n", NN_STATUS_BAD_REQUEST, NULL, true },
		{ "folded header", "GET /hello HTTP/1.1\r\nA: b\r\n c: d\r\n\r\n", NN_STATUS_BAD_REQUEST, NULL, true },
		{ "bare LF", "GET /hello HTTP/1.1\r\nA: b\nC: d\r\n\r\n", NN_STATUS_BAD_REQUEST, NULL, true },
		{ "bare CR", "GET /hello HTTP/1.1\r\nA: b\rC: d\r\n\r\n", NN_STATUS_BAD_REQUEST, NULL, true },
		{ "no colon", "GET /hello HTTP/1.1\r\nabc\r\n\r\n", NN_STATUS_BAD_REQUEST, NULL, true },
		{ "absolute target", "GET http://x/hello HTTP/1.1\r\n\r\n", NN_STATUS_BAD_REQUEST, NULL, true },
		{ "http 2", "GET /hello HTTP/2.0\r\n\r\n", NN_STATUS_VERSION_NOT_SUPPORTED, NULL, true },
		{ "garbage", "\x16\x03\x01\x02garbage\r\n\r\n", NN_STATUS_BAD_REQUEST, NULL, true },
		{ "extra word", "GET /hello HTTP/1.1 x\r\n\r\n", NN_STATUS_BAD_REQUEST, NULL, true },
		{ "body too large", POST "Content-Length: 65537\r\n\r\n", NN_STATUS_CONTENT_TOO_LARGE, NULL, true },
		{ "length overflow", POST "Content-Length: 99999999999999999999\r\n\r\n", NN_STATUS_CONTENT_TOO_LARGE, NULL, true },
		{ "bad chunk size", CHUNKED "zz\r\n", NN_STATUS_BAD_REQUEST, NULL, true },
		{ "chunk size overflow", CHUNKED "ffffffffffffffff1\r\n", NN_STATUS_BAD_REQUEST, NULL, true },
		{ "chunk too large", CHUNKED "10001\r\n", NN_STATUS_BAD_REQUEST, NULL, true },
		{ "chunk without CRLF", CHUNKED "1\r\naX0\r\n\r\n", NN_STATUS_BAD_REQUEST, NULL, true },
		{ "chunk line with LF", CHUNKED "1\na\r\n0\r\n\r\n", NN_STATUS_BAD_REQUEST, NULL, true },
		{ "chunk trailer", CHUNKED "0\r\nA: b\r\n\r\n", NN_STATUS_BAD_REQUEST, NULL, true }
	};
	static const char nul[] = "GET /hello HTTP/1.1\r\nA: b\0c\r\n\r\n";
	char body[1024], *big = (char *)malloc(400000);
	size_t n;

	for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
		run_case(cases[i].name, cases[i].request, strlen(cases[i].request), cases[i].status, cases[i].body, cases[i].closes);
	}
	run_case("NUL in a header", nul, sizeof(nul) - 1, NN_STATUS_BAD_REQUEST, NULL, true);

	for (int count = 32; count <= 33; ++count) {
		n = (size_t)snprintf(big, 400000, "GET /hello HTTP/1.1\r\n");
		for (int i = 0; i < count; ++i) {
			n += (size_t)snprintf(big + n, 400000 - n, "X%d: y\r\n", i);
		}
		n += (size_t)snprintf(big + n, 400000 - n, "\r\n");
		run_case("header count", big, n, count == 32 ? NN_STATUS_OK : NN_STATUS_HEADERS_TOO_LARGE, NULL, count == 33);
	}
	n = (size_t)snprintf(big, 400000, "GET /hello HTTP/1.1\r\nA: ");
	memset(big + n, 'a', 20000);
	run_case("large head", big, n + 20000, NN_STATUS_HEADERS_TOO_LARGE, NULL, true);

	n = (size_t)snprintf(big, 400000, POST "Content-Length: 2000000\r\n\r\n");
	memset(big + n, 'z', 300000);
	run_case("refused while still sending", big, n + 300000, NN_STATUS_CONTENT_TOO_LARGE, NULL, true);

	nn_socket_t fd = dial();
	put(fd, "GET /hello HTTP/1.1\r\n\r\nGET /nope HTTP/1.1\r\n\r\n" POST "Content-Length: 3\r\n\r\nhey", 23 + 22 + 21 + 24);
	bool ok = response(fd, body, sizeof(body)) == NN_STATUS_OK && !strcmp(body, "hi");
	ok = ok && response(fd, body, sizeof(body)) == NN_STATUS_NOT_FOUND && response(fd, body, sizeof(body)) == NN_STATUS_OK && !strcmp(body, "hey");
	check(ok, "three requests at once");
	const char *slow = CHUNKED "3\r\nhey\r\n0\r\n\r\n";
	for (const char *p = slow; *p; ++p) {
		put(fd, p, 1);
		nn_thread_sleep_ms(1);
	}
	check(response(fd, body, sizeof(body)) == NN_STATUS_OK && !strcmp(body, "hey"), "one byte at a time");
	const char *expect = POST "Expect: 100-continue\r\nContent-Length: 2\r\n\r\n";
	put(fd, expect, strlen(expect));
	ok = response(fd, body, sizeof(body)) == 100;
	put(fd, "ok", 2);
	check(ok && response(fd, body, sizeof(body)) == NN_STATUS_OK && !strcmp(body, "ok"), "100-continue");
	close_socket(fd);
	free(big);
}

static void test_slow_reader(TestServer *s)
{
	enum { COUNT = 2000 };
	static char flood[COUNT * 23];
	size_t out = 0, in = 0;
	char body[64];
	for (int i = 0; i < COUNT; ++i) {
		memcpy(flood + i * 23, "GET /hello HTTP/1.1\r\n\r\n", 23);
	}
	nn_socket_t fd = dial();
	for (uint64_t end = nn_now_ms() + 3000; nn_now_ms() < end;) {
		int n = (int)send(fd, flood, (int)sizeof(flood), MSG_NOSIGNAL);
		nn_mutex_lock(&s->mtx);
		for (NnHttpConn *c = s->http.conns; c; c = c->_next) {
			out = c->_out.cap > out ? c->_out.cap : out;
			in = c->_in.cap > in ? c->_in.cap : in;
		}
		nn_mutex_unlock(&s->mtx);
		if (n <= 0) {
			break;
		}
	}
	printf("client that never reads: at most %zu bytes out, %zu bytes in\n", out, in);
	check(out && out <= 65536 && in <= 1024 * 1024, "a client that never reads does not fill the memory");
	close_socket(fd);
	fd = dial();
	put(fd, flood, 23);
	check(response(fd, body, sizeof(body)) == NN_STATUS_OK, "others still get answers");
	close_socket(fd);
}

static void test_fuzz()
{
	static const char *const seeds[] = {
		"GET /hello HTTP/1.1\r\nHost: x\r\n\r\n",
		POST "Content-Length: 12\r\n\r\nhello world!",
		CHUNKED "5\r\nhello\r\n7;a=b\r\n world!\r\n0\r\n\r\n",
		"GET /query?a=1?b HTTP/1.0\r\nConnection: keep-alive\r\n\r\n",
		POST "Expect: 100-continue\r\nContent-Length: 2\r\n\r\nok",
		"GET /hello HTTP/1.1\r\n\r\n" POST "Content-Length: 1\r\n\r\nx"
	};
	nn_socket_t open[32];
	char body[64];
	for (int i = 0; i < 32; ++i) {
		open[i] = BAD;
	}
	for (int i = 0; i < 3000; ++i) {
		char b[300];
		const char *seed = seeds[rnd() % (sizeof(seeds) / sizeof(*seeds))];
		size_t n = strlen(seed);
		memcpy(b, seed, n);
		for (unsigned k = rnd() % 6 + 1; k && n > 1; --k) {
			size_t at = rnd() % n;
			switch (rnd() % 4) {
				case 0:
					b[at] = (char)rnd();
					break;
				case 1:
					memmove(b + at, b + at + 1, --n - at);
					break;
				case 2:
					memmove(b + at + 1, b + at, n++ - at);
					b[at] = "\r\n :;0a\xff"[rnd() % 8];
					break;
				default:
					n = rnd() % 8 ? n : at + 1;
					break;
			}
		}
		if (open[i % 32] != BAD) {
			close_socket(open[i % 32]);
		}
		if ((open[i % 32] = dial()) != BAD) {
			put(open[i % 32], b, n);
		}
	}
	for (int i = 0; i < 32; ++i) {
		if (open[i] != BAD) {
			close_socket(open[i]);
		}
	}
	nn_socket_t fd = dial();
	put(fd, "GET /hello HTTP/1.1\r\n\r\n", 23);
	check(response(fd, body, sizeof(body)) == NN_STATUS_OK, "still answers after broken requests");
	close_socket(fd);
}

static NN_THREAD_RETURN raw_server(void *arg)
{
	char tmp[2048];
	(void)arg;
	for (size_t i = 0; i < sizeof(raw_answers) / sizeof(*raw_answers); ++i) {
		nn_socket_t fd = accept(raw_listener, NULL, NULL);
		recv(fd, tmp, sizeof(tmp), 0);
		if (raw_answers[i]) {
			put(fd, raw_answers[i], strlen(raw_answers[i]));
		} else {
			recv(fd, tmp, sizeof(tmp), 0);
		}
		close_socket(fd);
	}
	return 0;
}

static NN_THREAD_RETURN cancel_soon(void *arg)
{
	nn_thread_sleep_ms(300);
	atomic_store((atomic_bool *)arg, true);
	return 0;
}

static void test_client(X509_STORE *good, X509_STORE *all)
{
	int status;
	char *r = call("GET", PLAIN "/hello", NULL, NULL, 3000, &status), *big = (char *)malloc(60001);
	check(r && status == NN_STATUS_OK && !strcmp(r, "hi"), "client get");
	free(r);
	memset(big, 'x', 60000);
	big[60000] = '\0';
	r = call("POST", PLAIN "/echo", big, NULL, 3000, &status);
	check(r && status == NN_STATUS_OK && !strcmp(r, big), "client post");
	free(r);
	r = call("GET", TLS "/hello", NULL, good, 3000, &status);
	check(r && status == NN_STATUS_OK && !strcmp(r, "hi"), "client https get");
	free(r);
	r = call("POST", TLS "/echo", big, good, 3000, &status);
	check(r && status == NN_STATUS_OK && !strcmp(r, big), "client https post");
	free(r);

	NnHttpCall c = {0};
	c.method = "POST";
	c.url = PLAIN "/echo";
	c.content_type = "text/plain";
	c.body = big;
	c.body_len = 60000;
	c.max_response = 59999;
	check(!nn_http_call(&c, &status, NULL), "response too large");
	free(big);

	X509_STORE *empty = X509_STORE_new();
	check(!call("GET", TLS "/hello", NULL, empty, 3000, &status), "unknown certificate");
	check(!call("GET", TLS "/hello", NULL, NULL, 3000, &status), "no certificates at all");
	X509_STORE_free(empty);
	check(!call("GET", "https://127.0.0.1:19183/hello", NULL, all, 3000, &status), "certificate for another name");
	check(!call("GET", "https://127.0.0.1:19184/hello", NULL, all, 3000, &status), "expired certificate");
	check(!call("GET", "https://127.0.0.1:19181/hello", NULL, all, 3000, &status), "https to a http port");
	uint64_t start = nn_now_ms();
	check(!call("GET", "http://127.0.0.1:19180/", NULL, NULL, 3000, &status) && nn_now_ms() - start < 3500, "nobody listens");

	struct sockaddr_in a;
	nn_thread_t thread, canceller;
	memset(&a, 0, sizeof(a));
	a.sin_family = AF_INET;
	a.sin_port = htons(19185);
	a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	raw_listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
#if !defined(_WIN32) && !defined(__WIN32__) && !defined(_WIN64)
	int on = 1;
	setsockopt(raw_listener, SOL_SOCKET, SO_REUSEADDR, (const char *)&on, sizeof(on));
#endif
	if (!check(!bind(raw_listener, (struct sockaddr *)&a, sizeof(a)) && !listen(raw_listener, 8), "raw server")) {
		return;
	}
	nn_thread_create(&thread, raw_server, NULL);
	for (size_t i = 0; raw_answers[i]; ++i) {
		r = call("GET", "http://127.0.0.1:19185/", NULL, NULL, 3000, &status);
		if (!check(raw_bodies[i] ? r && !strcmp(r, raw_bodies[i]) && status == (i == 5 ? NN_STATUS_NO_CONTENT : NN_STATUS_OK) : !r, "raw answer")) {
			printf("     answer %zu gave %s\n", i, r ? r : "NULL");
		}
		free(r);
	}
	atomic_bool cancel;
	atomic_init(&cancel, false);
	memset(&c, 0, sizeof(c));
	c.method = "GET";
	c.url = "http://127.0.0.1:19185/";
	c.max_response = 100;
	c.timeout_ms = 10000;
	c.cancel = &cancel;
	nn_thread_create(&canceller, cancel_soon, (void *)&cancel);
	start = nn_now_ms();
	check(!nn_http_call(&c, &status, NULL) && nn_now_ms() - start < 1500, "a call can be cancelled");
	nn_thread_join(canceller);
	nn_thread_join(thread);
	start = nn_now_ms();
	check(!call("GET", "http://127.0.0.1:19185/", NULL, NULL, 500, &status) && nn_now_ms() - start < 1500, "a call times out");
	close_socket(raw_listener);
}

int main()
{
	static TestServer server, other_name, expired;
	setvbuf(stdout, NULL, _IONBF, 0);
	test_b64();
	test_json_addr_url();

	X509_STORE *good = X509_STORE_new(), *all = X509_STORE_new();
	check(make_cert("http_test_1.pem", "http_test_1.key", "DNS:localhost,IP:127.0.0.1", false, good), "certificate");
	check(make_cert("http_test_2.pem", "http_test_2.key", "DNS:example.com,IP:127.0.0.2", false, all), "certificate");
	check(make_cert("http_test_3.pem", "http_test_3.key", "DNS:localhost,IP:127.0.0.1", true, all), "certificate");
	server.tick = answer_later;
	bool started = test_server_start(&server, on_request, NULL, 19181, 19182, "http_test_1.pem", "http_test_1.key")
		&& test_server_start(&other_name, on_request, NULL, 0, 19183, "http_test_2.pem", "http_test_2.key")
		&& test_server_start(&expired, on_request, NULL, 0, 19184, "http_test_3.pem", "http_test_3.key");
	if (!check(started, "server start")) {
		return finish();
	}

	nn_socket_t idle = dial();
	uint64_t idle_since = nn_now_ms();
	test_requests();
	test_client(good, all);
	test_slow_reader(&server);
	test_fuzz();

	while (nn_now_ms() - idle_since < 5300) {
		nn_thread_sleep_ms(50);
	}
	check(closed(idle), "an idle connection is closed");
	close_socket(idle);
	size_t left = 1;
	for (int i = 0; i < 6000 && left; i += 50) {
		nn_thread_sleep_ms(50);
		nn_mutex_lock(&server.mtx);
		left = server.http._conn_count;
		nn_mutex_unlock(&server.mtx);
	}
	check(!left && !server.http.conns, "no connection is left over");

	test_server_stop(&server);
	test_server_stop(&other_name);
	test_server_stop(&expired);
	X509_STORE_free(good);
	X509_STORE_free(all);
	const char *const files[] = { "http_test_1.pem", "http_test_1.key", "http_test_2.pem", "http_test_2.key", "http_test_3.pem", "http_test_3.key" };
	for (int i = 0; i < 6; ++i) {
		remove(files[i]);
	}
	return finish();
}
