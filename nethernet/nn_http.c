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

#include "nn_http.h"
#include "nn_internal.h"
#include <openssl/err.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#if defined(_WIN32) || defined(__WIN32__) || defined(_WIN64)
#include <ws2tcpip.h>
#define NN_BAD_SOCKET INVALID_SOCKET
#define nn_poll WSAPoll
#define nn_closesocket closesocket
#define NN_SHUT_WR SD_SEND
typedef WSAPOLLFD nn_pollfd;
#else
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#define NN_BAD_SOCKET -1
#define nn_poll poll
#define nn_closesocket close
#define NN_SHUT_WR SHUT_WR
typedef struct pollfd nn_pollfd;
#endif
#ifdef MSG_NOSIGNAL
#define NN_SEND_FLAGS MSG_NOSIGNAL
#else
#define NN_SEND_FLAGS 0
#endif

#define NN_HTTP_RECV_FAIL -1
#define NN_HTTP_READ_SIZE 16384
#define NN_HTTP_MAX_CHUNK_LINE 256

typedef enum
{
	CHUNK_INVALID,
	CHUNK_INCOMPLETE,
	CHUNK_DONE
} ChunkResult;

typedef struct
{
	bool has_length;
	size_t length;
	bool chunked;
	bool close;
	bool keep_alive;
	bool expect_continue;
} BodyInfo;

uint64_t nn_now_ms(void)
{
#if defined(_WIN32) || defined(__WIN32__) || defined(_WIN64)
	return (uint64_t)GetTickCount64();
#else
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
#endif
}

static bool would_block(void)
{
#if defined(_WIN32) || defined(__WIN32__) || defined(_WIN64)
	int e = WSAGetLastError();
	return e == WSAEWOULDBLOCK || e == WSAEINPROGRESS || e == WSAEINTR;
#else
	return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINPROGRESS || errno == EINTR;
#endif
}

static void setup_socket(nn_socket_t fd)
{
	int on = 1;
#if defined(_WIN32) || defined(__WIN32__) || defined(_WIN64)
	u_long nonblocking = 1;
	ioctlsocket(fd, FIONBIO, &nonblocking);
	SetHandleInformation((HANDLE)fd, HANDLE_FLAG_INHERIT, 0);
#else
	fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK);
	fcntl(fd, F_SETFD, FD_CLOEXEC);
#endif
#ifdef SO_NOSIGPIPE
	setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, (const char *)&on, sizeof(on));
#endif
	setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, (const char *)&on, sizeof(on));
}

bool nn_buf_append(NnHttpBuf *b, const void *data, size_t len)
{
	if (len > SIZE_MAX / 4 - b->len) {
		return false;
	}
	if (b->len + len + 1 > b->cap) {
		size_t cap = b->cap ? b->cap : 1024;
		while (cap < b->len + len + 1) {
			cap *= 2;
		}
		char *p = (char *)realloc(b->data, cap);
		if (!p) {
			return false;
		}
		b->data = p;
		b->cap = cap;
	}
	if (len) {
		memcpy(b->data + b->len, data, len);
		b->len += len;
	}
	return true;
}

void nn_buf_free(NnHttpBuf *b)
{
	free(b->data);
	memset(b, 0, sizeof(*b));
}

static bool is_token(nn_str s)
{
	for (size_t i = 0; i < s.len; ++i) {
		char x = s.buf[i];
		if (!((x >= 'a' && x <= 'z') || (x >= 'A' && x <= 'Z') || (x >= '0' && x <= '9') || (x && strchr("!#$%&'*+-.^_`|~", x)))) {
			return false;
		}
	}
	return s.len > 0;
}

static bool next_line(nn_str *rest, nn_str *line)
{
	for (size_t i = 0; i < rest->len; ++i) {
		char x = rest->buf[i];
		if (x == '\r') {
			if (i + 1 >= rest->len || rest->buf[i + 1] != '\n') {
				return false;
			}
			*line = nn_str_n(rest->buf, i);
			*rest = nn_str_n(rest->buf + i + 2, rest->len - i - 2);
			return true;
		}
		if (x == '\n' || x == '\0') {
			return false;
		}
	}
	return false;
}

static bool has_word(nn_str list, const char *word)
{
	nn_str item;
	while (nn_str_split(list, ',', &item, &list)) {
		while (item.len && (item.buf[0] == ' ' || item.buf[0] == '\t')) {
			++item.buf, --item.len;
		}
		while (item.len && (item.buf[item.len - 1] == ' ' || item.buf[item.len - 1] == '\t')) {
			--item.len;
		}
		if (nn_str_ieq(item, word)) {
			return true;
		}
	}
	return false;
}

static NnHttpStatus parse_headers(nn_str rest, NnHttpHeader *headers, size_t *count, BodyInfo *info)
{
	nn_str line;
	bool saw_encoding = false;
	*count = 0;
	memset(info, 0, sizeof(*info));
	while (rest.len) {
		if (!next_line(&rest, &line)) {
			return NN_STATUS_BAD_REQUEST;
		}
		if (!line.len) {
			break;
		}
		if (*count >= NN_HTTP_MAX_HEADERS) {
			return NN_STATUS_HEADERS_TOO_LARGE;
		}
		const char *colon = (const char *)memchr(line.buf, ':', line.len);
		if (!colon) {
			return NN_STATUS_BAD_REQUEST;
		}
		NnHttpHeader h = {
			nn_str_n(line.buf, (size_t)(colon - line.buf)),
			nn_str_n(colon + 1, line.len - (size_t)(colon - line.buf) - 1)
		};
		if (!is_token(h.name)) {
			return NN_STATUS_BAD_REQUEST;
		}
		while (h.value.len && (h.value.buf[0] == ' ' || h.value.buf[0] == '\t')) {
			++h.value.buf, --h.value.len;
		}
		while (h.value.len && (h.value.buf[h.value.len - 1] == ' ' || h.value.buf[h.value.len - 1] == '\t')) {
			--h.value.len;
		}
		if (nn_str_ieq(h.name, "Content-Length")) {
			size_t v = 0;
			if (!h.value.len || h.value.len > 9) {
				return h.value.len ? NN_STATUS_CONTENT_TOO_LARGE : NN_STATUS_BAD_REQUEST;
			}
			for (size_t i = 0; i < h.value.len; ++i) {
				if (h.value.buf[i] < '0' || h.value.buf[i] > '9') {
					return NN_STATUS_BAD_REQUEST;
				}
				v = v * 10 + (size_t)(h.value.buf[i] - '0');
			}
			if (info->has_length && info->length != v) {
				return NN_STATUS_BAD_REQUEST;
			}
			info->has_length = true;
			info->length = v;
		} else if (nn_str_ieq(h.name, "Transfer-Encoding")) {
			if (saw_encoding || !nn_str_ieq(h.value, "chunked")) {
				return NN_STATUS_NOT_IMPLEMENTED;
			}
			saw_encoding = info->chunked = true;
		} else if (nn_str_ieq(h.name, "Connection")) {
			info->close = info->close || has_word(h.value, "close");
			info->keep_alive = info->keep_alive || has_word(h.value, "keep-alive");
		} else if (nn_str_ieq(h.name, "Expect")) {
			info->expect_continue = nn_str_ieq(h.value, "100-continue");
		}
		headers[(*count)++] = h;
	}
	return info->chunked && info->has_length ? NN_STATUS_BAD_REQUEST : NN_STATUS_NONE;
}

static ChunkResult dechunk(char *body, size_t len, size_t *read, size_t *write, size_t max)
{
	while (*read < len) {
		size_t avail = len - *read, line = 0;
		const char *p = body + *read;
		while (line < avail && p[line] != '\n') {
			++line;
		}
		if (line > NN_HTTP_MAX_CHUNK_LINE) {
			return CHUNK_INVALID;
		}
		if (line == avail) {
			return CHUNK_INCOMPLETE;
		}
		size_t size = 0, digits = 0;
		for (; digits < line; ++digits) {
			char x = p[digits];
			int v = x >= '0' && x <= '9' ? x - '0' : x >= 'a' && x <= 'f' ? x - 'a' + 10 : x >= 'A' && x <= 'F' ? x - 'A' + 10 : -1;
			if (v < 0) {
				break;
			}
			if (digits >= 7) {
				return CHUNK_INVALID;
			}
			size = size << 4 | (size_t)v;
		}
		if (!digits || p[line - 1] != '\r' || (p[digits] != '\r' && p[digits] != ';' && p[digits] != ' ')) {
			return CHUNK_INVALID;
		}
		size_t data = line + 1;
		if (!size) {
			if (avail < data + 2) {
				return CHUNK_INCOMPLETE;
			}
			if (p[data] != '\r' || p[data + 1] != '\n') {
				return CHUNK_INVALID;
			}
			*read += data + 2;
			return CHUNK_DONE;
		}
		if (*write + size > max) {
			return CHUNK_INVALID;
		}
		if (avail < data + size + 2) {
			return CHUNK_INCOMPLETE;
		}
		if (p[data + size] != '\r' || p[data + size + 1] != '\n') {
			return CHUNK_INVALID;
		}
		memmove(body + *write, p + data, size);
		*write += size;
		*read += data + size + 2;
	}
	return CHUNK_INCOMPLETE;
}

static size_t find_head(const char *data, size_t len, size_t *scan)
{
	size_t i = *scan > 3 ? *scan - 3 : 0;
	for (; i + 4 <= len; ++i) {
		if (data[i] == '\r' && data[i + 1] == '\n' && data[i + 2] == '\r' && data[i + 3] == '\n') {
			return i + 4;
		}
	}
	*scan = len;
	return 0;
}

static const char *status_text(NnHttpStatus status)
{
	switch (status) {
		case NN_STATUS_OK:
			return "OK";
		case NN_STATUS_BAD_REQUEST:
			return "Bad Request";
		case NN_STATUS_UNAUTHORIZED:
			return "Unauthorized";
		case NN_STATUS_FORBIDDEN:
			return "Forbidden";
		case NN_STATUS_NOT_FOUND:
			return "Not Found";
		case NN_STATUS_METHOD_NOT_ALLOWED:
			return "Method Not Allowed";
		case NN_STATUS_CONTENT_TOO_LARGE:
			return "Content Too Large";
		case NN_STATUS_TOO_MANY_REQUESTS:
			return "Too Many Requests";
		case NN_STATUS_HEADERS_TOO_LARGE:
			return "Request Header Fields Too Large";
		case NN_STATUS_NOT_IMPLEMENTED:
			return "Not Implemented";
		case NN_STATUS_UNAVAILABLE:
			return "Service Unavailable";
		case NN_STATUS_VERSION_NOT_SUPPORTED:
			return "HTTP Version Not Supported";
		default:
			return "Internal Server Error";
	}
}

static bool conn_write(NnHttpConn *c, const char *data, size_t len)
{
	if (!c->_ssl) {
		return nn_buf_append(&c->_out, data, len);
	}
	while (len) {
		int part = len > 16384 ? 16384 : (int)len;
		ERR_clear_error();
		int n = SSL_write(c->_ssl, data, part);
		if (n <= 0) {
			return false;
		}
		data += n;
		len -= (size_t)n;
	}
	return true;
}

static bool conn_flush(NnHttpConn *c)
{
	if (c->_ssl) {
		char tmp[4096];
		int n;
		while ((n = BIO_read(SSL_get_wbio(c->_ssl), tmp, sizeof(tmp))) > 0) {
			if (!nn_buf_append(&c->_out, tmp, (size_t)n)) {
				return false;
			}
		}
	}
	while (c->_out_off < c->_out.len) {
		size_t left = c->_out.len - c->_out_off;
		int n = (int)send(c->_fd, c->_out.data + c->_out_off, left > 65536 ? 65536 : (int)left, NN_SEND_FLAGS);
		if (n <= 0) {
			return n < 0 && would_block();
		}
		c->_out_off += (size_t)n;
	}
	c->_out.len = c->_out_off = 0;
	return true;
}

void nn_http_reply(NnHttpConn *c, NnHttpStatus status, const char *content_type, const char *body, bool close)
{
	char head[256];
	size_t len = strlen(body);
	if (!c->_waiting || c->_dead) {
		return;
	}
	c->_waiting = false;
	c->_close_after = close || !c->_keep_alive;
	int n = snprintf(head, sizeof(head), "HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\nConnection: %s\r\n\r\n", (int)status, status_text(status), content_type, len, c->_close_after ? "close" : "keep-alive");
	if (n <= 0 || (size_t)n >= sizeof(head) || !conn_write(c, head, (size_t)n) || !conn_write(c, body, len)) {
		c->_dead = true;
	}
}

static void conn_refuse(NnHttpConn *c, NnHttpStatus status)
{
	char body[64];
	snprintf(body, sizeof(body), "%s\n", status_text(status));
	c->_waiting = true;
	nn_http_reply(c, status, "text/plain", body, true);
}

static NnHttpStatus parse_request_head(NnHttpConn *c, NnHttpRequest *r, BodyInfo *info)
{
	nn_str rest = nn_str_n(c->_in.data, c->_head_len), line, target, version;
	memset(r, 0, sizeof(*r));
	if (!next_line(&rest, &line) || !nn_str_split(line, ' ', &r->method, &line) || !nn_str_split(line, ' ', &target, &version)) {
		return NN_STATUS_BAD_REQUEST;
	}
	if (!is_token(r->method) || !target.len || target.buf[0] != '/') {
		return NN_STATUS_BAD_REQUEST;
	}
	for (size_t i = 0; i < target.len; ++i) {
		if ((unsigned char)target.buf[i] <= 0x20 || target.buf[i] == 0x7f) {
			return NN_STATUS_BAD_REQUEST;
		}
	}
	bool http10 = nn_str_eq(version, "HTTP/1.0");
	if (!http10 && !nn_str_eq(version, "HTTP/1.1")) {
		return version.len > 5 && !memcmp(version.buf, "HTTP/", 5) && !memchr(version.buf, ' ', version.len) ? NN_STATUS_VERSION_NOT_SUPPORTED : NN_STATUS_BAD_REQUEST;
	}
	nn_str_split(target, '?', &r->path, &r->query);
	NnHttpStatus status = parse_headers(rest, r->headers, &r->header_count, info);
	c->_keep_alive = http10 ? info->keep_alive && !info->close : !info->close;
	return status;
}

static void conn_process(NnHttpServer *s, NnHttpConn *c)
{
	if (c->_waiting || c->_close_after || c->_dead || c->_out.len) {
		return;
	}
	NnHttpRequest request;
	BodyInfo info;
	if (!c->_head_len) {
		while (c->_in.len >= 2 && c->_in.data[0] == '\r' && c->_in.data[1] == '\n') {
			memmove(c->_in.data, c->_in.data + 2, c->_in.len -= 2);
			c->_scan = 0;
		}
		c->_head_len = find_head(c->_in.data, c->_in.len, &c->_scan);
		if (c->_head_len > NN_HTTP_MAX_HEAD_SIZE || (!c->_head_len && c->_in.len > NN_HTTP_MAX_HEAD_SIZE)) {
			conn_refuse(c, NN_STATUS_HEADERS_TOO_LARGE);
			return;
		}
		if (!c->_head_len) {
			return;
		}
		NnHttpStatus status = parse_request_head(c, &request, &info);
		if (!status && info.length > s->max_body) {
			status = NN_STATUS_CONTENT_TOO_LARGE;
		}
		if (status) {
			conn_refuse(c, status);
			return;
		}
		c->_content_len = info.length;
		c->_chunked = info.chunked;
		c->_chunk_read = c->_chunk_write = 0;
		if (info.expect_continue && c->_in.len == c->_head_len && !conn_write(c, "HTTP/1.1 100 Continue\r\n\r\n", 25)) {
			c->_dead = true;
			return;
		}
	}

	size_t body_len = c->_content_len, total = c->_head_len + c->_content_len;
	if (c->_chunked) {
		ChunkResult r = dechunk(c->_in.data + c->_head_len, c->_in.len - c->_head_len, &c->_chunk_read, &c->_chunk_write, s->max_body);
		if (r == CHUNK_INVALID) {
			conn_refuse(c, NN_STATUS_BAD_REQUEST);
			return;
		}
		if (r == CHUNK_INCOMPLETE) {
			return;
		}
		body_len = c->_chunk_write;
		total = c->_head_len + c->_chunk_read;
	} else if (c->_in.len < total) {
		return;
	}

	parse_request_head(c, &request, &info);
	request.body = nn_str_n(c->_in.data + c->_head_len, body_len);
	c->_waiting = true;
	s->on_request(c, &request, s->arg);
	memmove(c->_in.data, c->_in.data + total, c->_in.len - total);
	c->_in.len -= total;
	c->_scan = c->_head_len = 0;
}

static bool conn_tls_read(NnHttpConn *c)
{
	char tmp[NN_HTTP_READ_SIZE];
	ERR_clear_error();
	if (!SSL_is_init_finished(c->_ssl)) {
		int r = SSL_do_handshake(c->_ssl);
		if (r != 1) {
			return SSL_get_error(c->_ssl, r) == SSL_ERROR_WANT_READ;
		}
	}
	ERR_clear_error();
	int n;
	while ((n = SSL_read(c->_ssl, tmp, sizeof(tmp))) > 0) {
		if (!c->lingering && !nn_buf_append(&c->_in, tmp, (size_t)n)) {
			return false;
		}
		ERR_clear_error();
	}
	int e = SSL_get_error(c->_ssl, n);
	c->_eof = c->_eof || e == SSL_ERROR_ZERO_RETURN;
	return e == SSL_ERROR_WANT_READ || e == SSL_ERROR_ZERO_RETURN;
}

static void conn_read(NnHttpServer *s, NnHttpConn *c)
{
	char tmp[NN_HTTP_READ_SIZE];
	for (int i = 0; i < 4 && !c->_eof; ++i) {
		int n = (int)recv(c->_fd, tmp, sizeof(tmp), 0);
		if (n < 0) {
			if (!would_block()) {
				c->_dead = true;
				return;
			}
			break;
		}
		if (!n) {
			c->_eof = true;
			break;
		}
		if (c->_ssl) {
			if (BIO_write(SSL_get_rbio(c->_ssl), tmp, n) != n || !conn_tls_read(c)) {
				conn_flush(c);
				c->_dead = true;
				return;
			}
		} else if (!c->lingering && !nn_buf_append(&c->_in, tmp, (size_t)n)) {
			c->_dead = true;
			return;
		}
	}
	if (c->lingering) {
		c->_dead = c->_dead || c->_eof;
		return;
	}
	if (c->_in.len > NN_HTTP_MAX_HEAD_SIZE + s->max_body * 2) {
		if (c->_waiting) {
			c->_dead = true;
		} else {
			conn_refuse(c, NN_STATUS_CONTENT_TOO_LARGE);
		}
		return;
	}
	conn_process(s, c);
}

static void conn_free(NnHttpConn *c)
{
	if (c->_ssl) {
		SSL_free(c->_ssl);
	}
	nn_closesocket(c->_fd);
	nn_buf_free(&c->_in);
	nn_buf_free(&c->_out);
	free(c);
}

static void from_sockaddr(const struct sockaddr_storage *ss, nn_addr *out)
{
	memset(out, 0, sizeof(*out));
	if (ss->ss_family == AF_INET6) {
		const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)ss;
		memcpy(out->ip, &a->sin6_addr, 16);
		out->port = ntohs(a->sin6_port);
		out->is_ip6 = true;
		nn_addr_normalize(out);
	} else {
		const struct sockaddr_in *a = (const struct sockaddr_in *)ss;
		memcpy(out->ip, &a->sin_addr, 4);
		out->port = ntohs(a->sin_port);
	}
}

static void accept_connections(NnHttpServer *s, size_t listener)
{
	for (int i = 0; i < 64; ++i) {
		struct sockaddr_storage ss;
		socklen_t ss_len = sizeof(ss);
		nn_socket_t fd = accept(s->_listeners[listener], (struct sockaddr *)&ss, &ss_len);
		if (fd == NN_BAD_SOCKET) {
			return;
		}
		nn_addr peer;
		from_sockaddr(&ss, &peer);
		NnHttpConn *c = s->on_accept(s, &peer, s->arg) ? (NnHttpConn *)calloc(1, sizeof(NnHttpConn)) : NULL;
		if (!c) {
			nn_closesocket(fd);
			continue;
		}
		setup_socket(fd);
		c->_fd = fd;
		c->peer = peer;
		c->id = ++s->_next_id;
		c->deadline_ms = nn_now_ms() + (uint64_t)s->lifetime_ms;
		if (s->_listener_tls[listener]) {
			BIO *in = BIO_new(BIO_s_mem()), *out = BIO_new(BIO_s_mem());
			c->_ssl = SSL_new(s->_tls);
			if (!in || !out || !c->_ssl) {
				BIO_free(in);
				BIO_free(out);
				conn_free(c);
				continue;
			}
			BIO_set_mem_eof_return(in, -1);
			BIO_set_mem_eof_return(out, -1);
			SSL_set_bio(c->_ssl, in, out);
			SSL_set_accept_state(c->_ssl);
		}
		c->_next = s->conns;
		s->conns = c;
		++s->_conn_count;
	}
}

bool nn_http_server_init(NnHttpServer *server)
{
	(void)server;
#if defined(_WIN32) || defined(__WIN32__) || defined(_WIN64)
	WSADATA data;
	return !WSAStartup(MAKEWORD(2, 2), &data);
#else
	return true;
#endif
}

bool nn_http_server_tls(NnHttpServer *s, const char *cert_path, const char *key_path)
{
	SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
	ERR_clear_error();
	if (!ctx || SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) != 1
		|| SSL_CTX_use_certificate_chain_file(ctx, cert_path) != 1
		|| SSL_CTX_use_PrivateKey_file(ctx, key_path, SSL_FILETYPE_PEM) != 1
		|| SSL_CTX_check_private_key(ctx) != 1
	) {
		char error[256];
		ERR_error_string_n(ERR_peek_last_error(), error, sizeof(error));
		nn_trace("unable to use the TLS certificate %s: %s", cert_path, error);
		SSL_CTX_free(ctx);
		return false;
	}
	SSL_CTX_set_options(ctx, SSL_OP_NO_RENEGOTIATION);
	SSL_CTX_free(s->_tls);
	s->_tls = ctx;
	return true;
}

NnHttpListenResult nn_http_server_listen(NnHttpServer *s, const nn_addr *addr, bool tls)
{
	struct sockaddr_storage ss;
	socklen_t len;
	int on = 1;
	if (s->_listener_count >= NN_HTTP_MAX_LISTENERS || (tls && !s->_tls)) {
		return NN_HTTP_LISTEN_FAILED;
	}
	memset(&ss, 0, sizeof(ss));
	if (addr->is_ip6) {
		struct sockaddr_in6 *a = (struct sockaddr_in6 *)&ss;
		a->sin6_family = AF_INET6;
		a->sin6_port = htons(addr->port);
		memcpy(&a->sin6_addr, addr->ip, 16);
		len = sizeof(*a);
	} else {
		struct sockaddr_in *a = (struct sockaddr_in *)&ss;
		a->sin_family = AF_INET;
		a->sin_port = htons(addr->port);
		memcpy(&a->sin_addr, addr->ip, 4);
		len = sizeof(*a);
	}
	nn_socket_t fd = socket(ss.ss_family, SOCK_STREAM, IPPROTO_TCP);
	if (fd == NN_BAD_SOCKET) {
		return NN_HTTP_LISTEN_NO_FAMILY;
	}
	setup_socket(fd);
#if defined(_WIN32) || defined(__WIN32__) || defined(_WIN64)
	setsockopt(fd, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&on, sizeof(on));
#else
	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, (const char *)&on, sizeof(on));
#endif
	if (addr->is_ip6) {
		setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, (const char *)&on, sizeof(on));
	}
	if (bind(fd, (struct sockaddr *)&ss, len) || listen(fd, 128)) {
#if defined(_WIN32) || defined(__WIN32__) || defined(_WIN64)
		bool no_family = WSAGetLastError() == WSAEADDRNOTAVAIL || WSAGetLastError() == WSAEAFNOSUPPORT;
#else
		bool no_family = errno == EADDRNOTAVAIL || errno == EAFNOSUPPORT;
#endif
		nn_closesocket(fd);
		return no_family ? NN_HTTP_LISTEN_NO_FAMILY : NN_HTTP_LISTEN_FAILED;
	}
	s->_listener_tls[s->_listener_count] = tls;
	s->_listeners[s->_listener_count++] = fd;
	return NN_HTTP_LISTEN_OK;
}

void nn_http_server_close_listeners(NnHttpServer *s)
{
	while (s->_listener_count) {
		nn_closesocket(s->_listeners[--s->_listener_count]);
	}
}

void nn_http_server_poll(NnHttpServer *s)
{
	size_t count = s->_listener_count + s->_conn_count, i = 0;
	if (count > s->_fds_cap) {
		void *p = realloc(s->_fds, (count + 64) * sizeof(nn_pollfd));
		if (!p) {
			return;
		}
		s->_fds = p;
		s->_fds_cap = count + 64;
	}
	nn_pollfd *fds = (nn_pollfd *)s->_fds;
	for (; i < s->_listener_count; ++i) {
		fds[i].fd = s->_listeners[i];
		fds[i].events = POLLIN;
		fds[i].revents = 0;
	}
	for (NnHttpConn *c = s->conns; c; c = c->_next, ++i) {
		fds[i].fd = c->_fd;
		fds[i].events = (short)((c->_eof ? 0 : POLLIN) | (c->_out.len ? POLLOUT : 0));
		fds[i].revents = 0;
	}
	bool ready = count && nn_poll(fds, (unsigned)count, 0) > 0;

	uint64_t now = nn_now_ms();
	i = s->_listener_count;
	for (NnHttpConn **link = &s->conns; *link;) {
		NnHttpConn *c = *link;
		short revents = ready ? fds[i].revents : 0;
		++i;
		if (revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) {
			if (c->_eof) {
				c->_dead = true;
			} else {
				conn_read(s, c);
			}
		} else if (!c->_waiting && c->_in.len && !c->lingering) {
			conn_process(s, c);
		}
		if (!c->_dead && !conn_flush(c)) {
			c->_dead = true;
		}
		if (!c->_dead && !c->_out.len && !c->_waiting) {
			if (c->_eof) {
				c->_dead = true;
			} else if (c->_close_after && !c->lingering) {
				c->lingering = true;
				if (c->_ssl) {
					ERR_clear_error();
					SSL_shutdown(c->_ssl);
					conn_flush(c);
				}
				shutdown(c->_fd, NN_SHUT_WR);
				if (now + NN_HTTP_LINGER_MS < c->deadline_ms) {
					c->deadline_ms = now + NN_HTTP_LINGER_MS;
				}
			}
		}
		if (c->_dead || now > c->deadline_ms) {
			*link = c->_next;
			--s->_conn_count;
			conn_free(c);
		} else {
			link = &c->_next;
		}
	}

	for (i = 0; ready && i < s->_listener_count; ++i) {
		if (fds[i].revents) {
			accept_connections(s, i);
		}
	}
}

void nn_http_server_free(NnHttpServer *s)
{
	nn_http_server_close_listeners(s);
	while (s->conns) {
		NnHttpConn *c = s->conns;
		s->conns = c->_next;
		conn_free(c);
	}
	SSL_CTX_free(s->_tls);
	free(s->_fds);
	memset(s, 0, sizeof(*s));
#if defined(_WIN32) || defined(__WIN32__) || defined(_WIN64)
	WSACleanup();
#endif
}

NnHttpConn *nn_http_find(NnHttpServer *s, unsigned long id)
{
	for (NnHttpConn *c = s->conns; c; c = c->_next) {
		if (c->id == id) {
			return c;
		}
	}
	return NULL;
}

bool nn_url_parse(const char *url, NnUrl *out)
{
	memset(out, 0, sizeof(*out));
	if (!url) {
		return false;
	}
	for (const unsigned char *p = (const unsigned char *)url; *p; ++p) {
		if (*p <= 0x20 || *p == 0x7f) {
			return false;
		}
	}
	if (!strncmp(url, "https://", 8)) {
		out->https = true;
		url += 8;
	} else if (!strncmp(url, "http://", 7)) {
		url += 7;
	} else {
		return false;
	}
	size_t authority = strcspn(url, "/?#"), host = authority;
	if (memchr(url, '@', authority)) {
		return false;
	}
	const char *start = url;
	if (url[0] == '[') {
		const char *end = (const char *)memchr(url, ']', authority);
		if (!end) {
			return false;
		}
		start = url + 1;
		host = (size_t)(end - start);
		url = end + 1;
		authority -= host + 2;
	} else {
		const char *colon = (const char *)memchr(url, ':', authority);
		host = colon ? (size_t)(colon - url) : authority;
		url += host;
		authority -= host;
	}
	if (host >= sizeof(out->host)) {
		return false;
	}
	memcpy(out->host, start, host);
	unsigned long port = out->https ? 443 : 80;
	if (authority) {
		if (url[0] != ':' || authority < 2 || authority > 6) {
			return false;
		}
		port = 0;
		for (size_t i = 1; i < authority; ++i) {
			if (url[i] < '0' || url[i] > '9') {
				return false;
			}
			port = port * 10 + (unsigned long)(url[i] - '0');
		}
	}
	if (!port || port > 65535) {
		return false;
	}
	out->port = (uint16_t)port;
	out->path = url + authority;
	return true;
}

static bool client_wait(const NnClient *c, short events, uint64_t until)
{
	if (until > c->deadline) {
		until = c->deadline;
	}
	for (uint64_t now = nn_now_ms(); now < until && !(c->cancel && atomic_load(c->cancel)); now = nn_now_ms()) {
		nn_pollfd p;
		memset(&p, 0, sizeof(p));
		p.fd = c->fd;
		p.events = events;
		uint64_t left = until - now;
		int n = nn_poll(&p, 1, left < 50 ? (int)left : 50);
		if (n > 0) {
			return true;
		}
		if (n < 0 && !would_block()) {
			return false;
		}
	}
	return false;
}

static bool client_send_raw(NnClient *c, const char *data, size_t len)
{
	while (len) {
		int n = (int)send(c->fd, data, len > 65536 ? 65536 : (int)len, NN_SEND_FLAGS);
		if (n > 0) {
			data += n;
			len -= (size_t)n;
		} else if (n == 0 || !would_block() || !client_wait(c, POLLOUT, c->deadline)) {
			return false;
		}
	}
	return true;
}

static int client_recv_raw(NnClient *c, char *data, size_t cap)
{
	int n;
	do {
		n = (int)recv(c->fd, data, (int)cap, 0);
	} while (n < 0 && would_block() && client_wait(c, POLLIN, c->deadline));
	return n < 0 ? NN_HTTP_RECV_FAIL : n;
}

static bool client_tls_flush(NnClient *c)
{
	char tmp[4096];
	int n;
	while ((n = BIO_read(SSL_get_wbio(c->ssl), tmp, sizeof(tmp))) > 0) {
		if (!client_send_raw(c, tmp, (size_t)n)) {
			return false;
		}
	}
	return true;
}

static bool client_tls_more(NnClient *c, int result)
{
	char tmp[NN_HTTP_READ_SIZE];
	if (SSL_get_error(c->ssl, result) != SSL_ERROR_WANT_READ || !client_tls_flush(c)) {
		return false;
	}
	int n = client_recv_raw(c, tmp, sizeof(tmp));
	return n > 0 && BIO_write(SSL_get_rbio(c->ssl), tmp, n) == n;
}

static bool client_tls_start(NnClient *c, const char *host, X509_STORE *ca_store)
{
	nn_addr literal;
	BIO *in = BIO_new(BIO_s_mem()), *out = BIO_new(BIO_s_mem());
	c->ctx = SSL_CTX_new(TLS_client_method());
	c->ssl = c->ctx ? SSL_new(c->ctx) : NULL;
	if (!in || !out || !c->ssl || !ca_store) {
		BIO_free(in);
		BIO_free(out);
		return false;
	}
	BIO_set_mem_eof_return(in, -1);
	BIO_set_mem_eof_return(out, -1);
	SSL_set_bio(c->ssl, in, out);
	SSL_CTX_set1_cert_store(c->ctx, ca_store);
	SSL_set_verify(c->ssl, SSL_VERIFY_PEER, NULL);
	bool named = nn_addr_parse(host, &literal)
				? X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(c->ssl), host) == 1
				: X509_VERIFY_PARAM_set1_host(SSL_get0_param(c->ssl), host, 0) == 1 && SSL_set_tlsext_host_name(c->ssl, host) == 1;
	if (!named || SSL_set_min_proto_version(c->ssl, TLS1_2_VERSION) != 1) {
		return false;
	}
	ERR_clear_error();
	int r;
	while ((r = SSL_connect(c->ssl)) != 1) {
		if (!client_tls_more(c, r)) {
			nn_trace("TLS with %s failed: %s", host, X509_verify_cert_error_string(SSL_get_verify_result(c->ssl)));
			return false;
		}
		ERR_clear_error();
	}
	return client_tls_flush(c);
}

bool nn_client_send(NnClient *c, const char *data, size_t len)
{
	if (!c->ssl) {
		return client_send_raw(c, data, len);
	}
	while (len) {
		ERR_clear_error();
		int n = SSL_write(c->ssl, data, len > 16384 ? 16384 : (int)len);
		if (n <= 0) {
			return false;
		}
		data += n;
		len -= (size_t)n;
	}
	return client_tls_flush(c);
}

int nn_client_recv(NnClient *c, char *data, size_t cap)
{
	if (!c->ssl) {
		return client_recv_raw(c, data, cap);
	}
	ERR_clear_error();
	int n;
	while ((n = SSL_read(c->ssl, data, (int)cap)) <= 0) {
		if (SSL_get_error(c->ssl, n) == SSL_ERROR_ZERO_RETURN) {
			return 0;
		}
		if (!client_tls_more(c, n)) {
			return NN_HTTP_RECV_FAIL;
		}
		ERR_clear_error();
	}
	return n;
}

static bool client_connect(NnClient *c, const NnUrl *url)
{
	char port[8];
	struct addrinfo hints, *list = NULL;
	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_STREAM;
	hints.ai_protocol = IPPROTO_TCP;
	snprintf(port, sizeof(port), "%u", (unsigned)url->port);
	if (getaddrinfo(url->host, port, &hints, &list)) {
		nn_trace("unable to resolve %s", url->host);
		return false;
	}
	bool ok = false;
	for (struct addrinfo *a = list; a && !ok; a = a->ai_next) {
		uint64_t now = nn_now_ms();
		if (now >= c->deadline) {
			break;
		}
		c->fd = socket(a->ai_family, a->ai_socktype, a->ai_protocol);
		if (c->fd == NN_BAD_SOCKET) {
			continue;
		}
		setup_socket(c->fd);
		uint64_t until = a->ai_next ? now + (c->deadline - now) / 3 : c->deadline;
		ok = !connect(c->fd, a->ai_addr, (socklen_t)a->ai_addrlen);
		if (!ok && would_block() && client_wait(c, POLLOUT, until)) {
			int error = 0;
			socklen_t error_len = sizeof(error);
			ok = !getsockopt(c->fd, SOL_SOCKET, SO_ERROR, (char *)&error, &error_len) && !error;
		}
		if (!ok) {
			nn_closesocket(c->fd);
			c->fd = NN_BAD_SOCKET;
		}
	}
	freeaddrinfo(list);
	return ok;
}

bool nn_client_open(NnClient *c, const NnUrl *url, X509_STORE *ca_store, int timeout_ms, const atomic_bool *cancel)
{
	memset(c, 0, sizeof(*c));
	c->fd = NN_BAD_SOCKET;
	c->deadline = nn_now_ms() + (uint64_t)(timeout_ms > 0 ? timeout_ms : 10000);
	c->cancel = cancel;
	return client_connect(c, url) && (!url->https || client_tls_start(c, url->host, ca_store));
}

void nn_client_finish(NnClient *c, int timeout_ms)
{
	char data[4096];
	c->cancel = NULL;
	c->deadline = nn_now_ms() + (uint64_t)timeout_ms;
	shutdown(c->fd, NN_SHUT_WR);
	bool more = true;
	while (more && nn_now_ms() < c->deadline) {
		more = client_recv_raw(c, data, sizeof(data)) > 0;
	}
}

void nn_client_close(NnClient *c)
{
	SSL_free(c->ssl);
	SSL_CTX_free(c->ctx);
	if (c->fd != NN_BAD_SOCKET) {
		nn_closesocket(c->fd);
	}
	memset(c, 0, sizeof(*c));
	c->fd = NN_BAD_SOCKET;
}

bool nn_client_read_ready(NnClient *c, NnHttpBuf *out, size_t max)
{
	char tmp[NN_HTTP_READ_SIZE];
	while (out->len < max) {
		if (c->ssl) {
			ERR_clear_error();
			int plain = SSL_read(c->ssl, tmp, sizeof(tmp));
			if (plain > 0) {
				if (!nn_buf_append(out, tmp, (size_t)plain)) {
					return false;
				}
				continue;
			}
			if (SSL_get_error(c->ssl, plain) != SSL_ERROR_WANT_READ || !client_tls_flush(c)) {
				return false;
			}
		}
		int n = (int)recv(c->fd, tmp, sizeof(tmp), 0);
		if (n <= 0) {
			return n < 0 && would_block();
		}
		if (c->ssl ? BIO_write(SSL_get_rbio(c->ssl), tmp, n) != n : !nn_buf_append(out, tmp, (size_t)n)) {
			return false;
		}
	}
	return true;
}

static bool client_request(NnClient *c, const NnHttpCall *call, const NnUrl *url)
{
	NnHttpBuf b = {0};
	char port[8] = "", length[96] = "";
	bool v6 = strchr(url->host, ':') != NULL;
	if (url->port != (url->https ? 443 : 80)) {
		snprintf(port, sizeof(port), ":%u", (unsigned)url->port);
	}
	size_t cap = strlen(call->method) + strlen(url->path) + strlen(url->host) + 256;
	char *head = (char *)malloc(cap);
	if (!head) {
		return false;
	}
	if (call->body) {
		snprintf(length, sizeof(length), "Content-Type: %.40s\r\nContent-Length: %zu\r\n", call->content_type, call->body_len);
	}
	int n = snprintf(head, cap, "%s %s%s HTTP/1.1\r\nHost: %s%s%s%s\r\nUser-Agent: CNetherNet\r\nConnection: close\r\n%s\r\n", call->method, url->path[0] == '/' ? "" : "/", url->path, v6 ? "[" : "", url->host, v6 ? "]" : "", port, length);
	bool ok = n > 0 && (size_t)n < cap && nn_buf_append(&b, head, (size_t)n) && (!call->body || nn_buf_append(&b, call->body, call->body_len)) && nn_client_send(c, b.data, b.len);
	free(head);
	nn_buf_free(&b);
	return ok;
}

static char *client_response(NnClient *c, size_t max, int *status, size_t *body_len)
{
	NnHttpBuf in = {0};
	NnHttpHeader headers[NN_HTTP_MAX_HEADERS];
	BodyInfo info = {0};
	size_t scan = 0, head = 0, count = 0, chunk_read = 0, length = 0;
	bool done = false;
	while (!done) {
		char tmp[NN_HTTP_READ_SIZE];
		int n = nn_client_recv(c, tmp, sizeof(tmp));
		if (n < 0 || (!n && (!head || info.chunked || info.has_length))) {
			break;
		}
		if (n && !nn_buf_append(&in, tmp, (size_t)n)) {
			break;
		}
		while (!head && (head = find_head(in.data, in.len, &scan))) {
			nn_str rest = nn_str_n(in.data, head), line;
			if (head > NN_HTTP_MAX_HEAD_SIZE || !next_line(&rest, &line) || line.len < 12 || memcmp(line.buf, "HTTP/1.", 7) || line.buf[8] != ' ') {
				goto fail;
			}
			int code = 0;
			for (int i = 9; i < 12; ++i) {
				if (line.buf[i] < '0' || line.buf[i] > '9') {
					goto fail;
				}
				code = code * 10 + line.buf[i] - '0';
			}
			if (parse_headers(rest, headers, &count, &info)) {
				goto fail;
			}
			if (code / 100 == 1) {
				memmove(in.data, in.data + head, in.len -= head);
				head = scan = 0;
				continue;
			}
			*status = code;
			if (code == NN_STATUS_NO_CONTENT || code == NN_STATUS_NOT_MODIFIED) {
				info.chunked = false;
				info.has_length = true;
				info.length = 0;
			}
		}
		if (!head) {
			if (in.len > NN_HTTP_MAX_HEAD_SIZE) {
				break;
			}
			continue;
		}
		if (info.chunked) {
			ChunkResult r = dechunk(in.data + head, in.len - head, &chunk_read, &length, max);
			if (r == CHUNK_INVALID) {
				break;
			}
			done = r == CHUNK_DONE;
		} else {
			length = info.has_length ? info.length : in.len - head;
			done = info.has_length ? in.len - head >= info.length : !n;
		}
		if (length > max || in.len > NN_HTTP_MAX_HEAD_SIZE + max * 2) {
			done = false;
			break;
		}
	}
	if (done) {
		char *body = (char *)malloc(length + 1);
		if (body) {
			memcpy(body, in.data + head, length);
			body[length] = '\0';
			if (body_len) {
				*body_len = length;
			}
		}
		nn_buf_free(&in);
		return body;
	}
fail:
	nn_buf_free(&in);
	return NULL;
}

char *nn_http_call(const NnHttpCall *call, int *status, size_t *body_len)
{
	NnUrl url;
	NnClient c;
	char *body = NULL;
	if (!nn_url_parse(call->url, &url) || !url.host[0]) {
		return NULL;
	}
	if (nn_client_open(&c, &url, call->ca_store, call->timeout_ms, call->cancel) && client_request(&c, call, &url)) {
		body = client_response(&c, call->max_response, status, body_len);
	}
	nn_client_close(&c);
	return body;
}
