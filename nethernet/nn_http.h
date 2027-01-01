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

#pragma once

#include "nn_util.h"
#include <stdatomic.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#if defined(_WIN32) || defined(__WIN32__) || defined(_WIN64)
#include <winsock2.h>
typedef SOCKET nn_socket_t;
#else
typedef int nn_socket_t;
#endif

#define NN_HTTP_MAX_HEADERS 32
#define NN_HTTP_MAX_HEAD_SIZE (16 * 1024)
#define NN_HTTP_MAX_LISTENERS 8
#define NN_HTTP_LINGER_MS 1000

typedef enum
{
	NN_STATUS_NONE = 0,
	NN_STATUS_SWITCHING_PROTOCOLS = 101,
	NN_STATUS_OK = 200,
	NN_STATUS_NO_CONTENT = 204,
	NN_STATUS_NOT_MODIFIED = 304,
	NN_STATUS_BAD_REQUEST = 400,
	NN_STATUS_UNAUTHORIZED = 401,
	NN_STATUS_FORBIDDEN = 403,
	NN_STATUS_NOT_FOUND = 404,
	NN_STATUS_METHOD_NOT_ALLOWED = 405,
	NN_STATUS_CONTENT_TOO_LARGE = 413,
	NN_STATUS_TOO_MANY_REQUESTS = 429,
	NN_STATUS_HEADERS_TOO_LARGE = 431,
	NN_STATUS_SERVER_ERROR = 500,
	NN_STATUS_NOT_IMPLEMENTED = 501,
	NN_STATUS_UNAVAILABLE = 503,
	NN_STATUS_VERSION_NOT_SUPPORTED = 505
} NnHttpStatus;

typedef struct
{
	nn_str name;
	nn_str value;
} NnHttpHeader;

typedef struct
{
	nn_str method;
	nn_str path;
	nn_str query;
	nn_str body;
	NnHttpHeader headers[NN_HTTP_MAX_HEADERS];
	size_t header_count;
} NnHttpRequest;

typedef struct
{
	char *data;
	size_t len;
	size_t cap;
} NnHttpBuf;

typedef struct
{
	nn_socket_t fd;
	SSL_CTX *ctx;
	SSL *ssl;
	uint64_t deadline;
	const atomic_bool *cancel;
} NnClient;

typedef struct _NnHttpConn
{
	unsigned long id;
	nn_addr peer;
	uint64_t deadline_ms;
	bool lingering;

	nn_socket_t _fd;
	SSL *_ssl;
	NnHttpBuf _in;
	NnHttpBuf _out;
	size_t _out_off;
	size_t _scan;
	size_t _head_len;
	size_t _content_len;
	size_t _chunk_read;
	size_t _chunk_write;
	bool _chunked;
	bool _keep_alive;
	bool _waiting;
	bool _close_after;
	bool _eof;
	bool _dead;
	struct _NnHttpConn *_next;
} NnHttpConn;

typedef struct NnHttpServer
{
	NnHttpConn *conns;
	bool (*on_accept)(struct NnHttpServer *server, const nn_addr *peer, void *arg);
	void (*on_request)(NnHttpConn *conn, const NnHttpRequest *request, void *arg);
	void *arg;
	size_t max_body;
	int lifetime_ms;
	nn_socket_t _listeners[NN_HTTP_MAX_LISTENERS];
	bool _listener_tls[NN_HTTP_MAX_LISTENERS];
	size_t _listener_count;
	size_t _conn_count;
	unsigned long _next_id;
	SSL_CTX *_tls;
	void *_fds;
	size_t _fds_cap;
} NnHttpServer;

typedef enum
{
	NN_HTTP_LISTEN_OK,
	NN_HTTP_LISTEN_FAILED,
	NN_HTTP_LISTEN_NO_FAMILY
} NnHttpListenResult;

bool nn_http_server_init(NnHttpServer *server);
bool nn_http_server_tls(NnHttpServer *server, const char *cert_path, const char *key_path);
NnHttpListenResult nn_http_server_listen(NnHttpServer *server, const nn_addr *addr, bool tls);
void nn_http_server_close_listeners(NnHttpServer *server);
void nn_http_server_poll(NnHttpServer *server);
void nn_http_server_free(NnHttpServer *server);

NnHttpConn *nn_http_find(NnHttpServer *server, unsigned long id);
void nn_http_reply(NnHttpConn *conn, NnHttpStatus status, const char *content_type, const char *body, bool close);

typedef struct
{
	bool https;
	char host[256];
	uint16_t port;
	const char *path;
} NnUrl;

bool nn_url_parse(const char *url, NnUrl *out);
bool nn_client_open(NnClient *c, const NnUrl *url, X509_STORE *ca_store, int timeout_ms, const atomic_bool *cancel);
void nn_client_finish(NnClient *c, int timeout_ms);
void nn_client_close(NnClient *c);
bool nn_client_send(NnClient *c, const char *data, size_t len);
int nn_client_recv(NnClient *c, char *data, size_t cap);
bool nn_client_read_ready(NnClient *c, NnHttpBuf *out, size_t max);
bool nn_buf_append(NnHttpBuf *b, const void *data, size_t len);
void nn_buf_free(NnHttpBuf *b);

typedef struct
{
	const char *method;
	const char *url;
	const char *content_type;
	const char *body;
	size_t body_len;
	size_t max_response;
	X509_STORE *ca_store;
	int timeout_ms;
	const atomic_bool *cancel;
} NnHttpCall;

char *nn_http_call(const NnHttpCall *call, int *status, size_t *body_len);

uint64_t nn_now_ms(void);
